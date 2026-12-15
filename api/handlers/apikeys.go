package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/senthilnasa/mailvex/api/middleware"
	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
)

type CreateAPIKeyRequest struct {
	Name           string   `json:"name"`
	Environment    string   `json:"environment"` // live or test
	Scopes         []string `json:"scopes"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	AllowedCIDRs   []string `json:"allowed_cidrs,omitempty"`
	StreamID       *string  `json:"stream_id,omitempty"`
	// UserID binds the key to a member of the tenant ("me" for the caller). Empty: tenant-wide.
	UserID    string     `json:"user_id,omitempty"`
	RateLimit int        `json:"rate_limit,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// CreateAPIKeyHandler generates a new API key with the token returned once
func (a *API) CreateAPIKeyHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)

	var req CreateAPIKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":{"code":"invalid_request","message":"Malformed JSON"}}`, http.StatusBadRequest)
		return
	}

	if req.Name == "" {
		http.Error(w, `{"error":{"code":"validation_failed","message":"Key name is required"}}`, http.StatusBadRequest)
		return
	}

	env := req.Environment
	if env != "test" {
		env = "live"
	}

	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []string{"send.email", "messages.read"}
	}

	caller, _ := r.Context().Value(middleware.UserKey).(*domain.User)
	callerKey, _ := r.Context().Value(middleware.APIKeyKey).(*domain.APIKey)

	// Nobody hands out more than they hold: a member's key gets at most the member's permissions.
	callerPerms, err := a.callerPermissions(r, tenantID, caller, callerKey)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "forbidden", err.Error())
		return
	}
	if callerPerms != nil {
		for _, sc := range scopes {
			if sc == "*" || !containsString(callerPerms, sc) {
				writeJSONError(w, http.StatusForbidden, "scope_not_allowed", "You cannot grant the scope '"+sc+"': your own role does not have it")
				return
			}
		}
	}

	// Sending domains the key may use: each must be a domain of this tenant.
	var allowedDomains []string
	for _, d := range req.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
		if d == "" {
			continue
		}
		dom, err := a.repo.GetDomainByName(r.Context(), d)
		if err != nil || dom == nil || dom.TenantID != tenantID {
			writeJSONError(w, http.StatusBadRequest, "invalid_domain", "'"+d+"' is not a domain of this tenant")
			return
		}
		allowedDomains = append(allowedDomains, d)
	}

	// The user the key belongs to.
	var keyUserID *string
	if uid := strings.TrimSpace(req.UserID); uid != "" {
		if uid == "me" {
			if caller == nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_user", "user_id 'me' needs a signed-in user")
				return
			}
			uid = caller.ID
		}
		target, err := a.repo.GetUserByID(r.Context(), uid)
		if err != nil || target == nil || (target.Status != "" && target.Status != "active") {
			writeJSONError(w, http.StatusBadRequest, "invalid_user", "User not found or not active")
			return
		}
		if !target.IsPlatformAdmin {
			if mem, err := a.repo.GetTenantMembership(r.Context(), tenantID, uid); err != nil || mem == nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_user", "That user is not a member of this tenant")
				return
			}
		}
		// Making a key for someone else is user administration.
		if caller == nil || (uid != caller.ID && callerPerms != nil && !containsString(callerPerms, "users.write")) {
			writeJSONError(w, http.StatusForbidden, "forbidden", "Only members who can manage users may create keys for another user")
			return
		}
		keyUserID = &uid
	}
	var createdBy *string
	if caller != nil {
		createdBy = &caller.ID
	}

	rateLimit := req.RateLimit
	if rateLimit <= 0 {
		rateLimit = 100
	}

	rawKey, keyHash, prefix, lastFour, err := crypto.GenerateAPIKey(env)
	if err != nil {
		http.Error(w, `{"error":{"code":"keygen_failed","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	keyID := crypto.NewULID(crypto.PrefixAPIKey)
	apiKey := &domain.APIKey{
		ID:             keyID,
		TenantID:       tenantID,
		Name:           req.Name,
		Prefix:         prefix,
		KeyHash:        keyHash,
		LastFour:       lastFour,
		Environment:    env,
		Scopes:         scopes,
		AllowedDomains: allowedDomains,
		AllowedCIDRs:   req.AllowedCIDRs,
		StreamID:       req.StreamID,
		UserID:         keyUserID,
		CreatedBy:      createdBy,
		RateLimit:      rateLimit,
		ExpiresAt:      req.ExpiresAt,
		CreatedAt:      time.Now().UTC(),
	}

	if err := a.repo.CreateAPIKey(r.Context(), apiKey); err != nil {
		http.Error(w, `{"error":{"code":"db_error","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"token":           rawKey, // returned once!
		"id":              apiKey.ID,
		"name":            apiKey.Name,
		"prefix":          apiKey.Prefix,
		"last_four":       apiKey.LastFour,
		"environment":     apiKey.Environment,
		"scopes":          apiKey.Scopes,
		"allowed_domains": apiKey.AllowedDomains,
		"user_id":         apiKey.UserID,
		"created_at":      apiKey.CreatedAt,
	})
}

// callerPermissions returns what the caller may grant: nil means everything (a platform admin,
// or a tenant-wide key with "*"), otherwise the caller's role permissions or key scopes.
func (a *API) callerPermissions(r *http.Request, tenantID string, caller *domain.User, callerKey *domain.APIKey) ([]string, error) {
	if callerKey != nil {
		if containsString(callerKey.Scopes, "*") {
			return middleware.APIKeyOwnerPermissions(r.Context(), a.repo, callerKey)
		}
		return callerKey.Scopes, nil
	}
	if caller == nil {
		return nil, fmt.Errorf("authentication required")
	}
	if caller.IsPlatformAdmin {
		return nil, nil
	}
	mem, err := a.repo.GetTenantMembership(r.Context(), tenantID, caller.ID)
	if err != nil || mem == nil {
		return nil, fmt.Errorf("no role in this tenant")
	}
	perms, err := a.repo.GetRolePermissions(r.Context(), mem.RoleID)
	if err != nil {
		return nil, err
	}
	if perms == nil {
		perms = []string{}
	}
	return perms, nil
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// tenantMember is one member of a tenant as the console shows it.
type tenantMember struct {
	UserID          string `json:"user_id"`
	Email           string `json:"email"`
	RoleID          string `json:"role_id"`
	Status          string `json:"status"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
}

// ListTenantMembersHandler lists the users of the active tenant (GET /v1/tenant/members).
func (a *API) ListTenantMembersHandler(w http.ResponseWriter, r *http.Request) {
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	mems, err := a.repo.ListTenantMemberships(r.Context(), tenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	out := make([]tenantMember, 0, len(mems))
	for _, m := range mems {
		u, err := a.repo.GetUserByID(r.Context(), m.UserID)
		if err != nil || u == nil {
			continue
		}
		out = append(out, tenantMember{UserID: u.ID, Email: u.Email, RoleID: m.RoleID, Status: u.Status, IsPlatformAdmin: u.IsPlatformAdmin})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
}

// ListAPIKeysHandler lists active API keys for active tenant
func (a *API) ListAPIKeysHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)

	keys, err := a.repo.ListAPIKeys(r.Context(), tenantID)
	if err != nil {
		http.Error(w, `{"error":{"code":"internal_error","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	// Name the user each key belongs to.
	type keyView struct {
		*domain.APIKey
		UserEmail string `json:"user_email,omitempty"`
	}
	emails := map[string]string{}
	out := make([]keyView, 0, len(keys))
	for _, k := range keys {
		v := keyView{APIKey: k}
		if k.UserID != nil {
			if e, ok := emails[*k.UserID]; ok {
				v.UserEmail = e
			} else if u, err := a.repo.GetUserByID(r.Context(), *k.UserID); err == nil && u != nil {
				emails[*k.UserID] = u.Email
				v.UserEmail = u.Email
			}
		}
		out = append(out, v)
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"data": out,
	})
}

// RevokeAPIKeyHandler revokes an API key immediately
func (a *API) RevokeAPIKeyHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tenantID, _ := r.Context().Value(middleware.TenantIDKey).(string)
	id := r.PathValue("id")

	if err := a.repo.RevokeAPIKey(r.Context(), tenantID, id); err != nil {
		http.Error(w, `{"error":{"code":"revoke_failed","message":"`+err.Error()+`"}}`, http.StatusInternalServerError)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"id":     id,
		"status": "revoked",
	})
}
