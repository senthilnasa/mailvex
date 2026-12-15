import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react'

/*
 * Toasts and dialogs that replace the browser's alert(), confirm() and prompt().
 *
 *   notify.success('Saved')            notify.error(err.message)
 *   if (!(await confirmDialog({ title: 'Delete?', danger: true }))) return
 *   const reason = await promptDialog({ title: 'Reason', defaultValue: '...' })  // null if cancelled
 *
 * They work from any code (no hook needed): <FeedbackHost /> mounted once renders them.
 */

type ToastKind = 'success' | 'error' | 'info' | 'warning'

interface Toast {
  id: number
  kind: ToastKind
  title?: string
  message: string
}

interface DialogRequest {
  id: number
  mode: 'confirm' | 'prompt'
  title: string
  message?: string
  confirmLabel: string
  cancelLabel: string
  danger: boolean
  defaultValue: string
  placeholder?: string
  multiline: boolean
  resolve: (value: any) => void
}

type Listener = () => void

let nextId = 1
let toasts: Toast[] = []
let dialogs: DialogRequest[] = []
const listeners = new Set<Listener>()
const emit = () => listeners.forEach((l) => l())

function push(kind: ToastKind, message: string, title?: string, durationMs?: number) {
  const id = nextId++
  toasts = [...toasts, { id, kind, message: String(message ?? ''), title }]
  emit()
  const ms = durationMs ?? (kind === 'error' ? 7000 : 4500)
  if (ms > 0) setTimeout(() => dismissToast(id), ms)
  return id
}

export function dismissToast(id: number) {
  toasts = toasts.filter((t) => t.id !== id)
  emit()
}

export const notify = {
  success: (message: string, title?: string) => push('success', message, title),
  error: (message: string, title?: string) => push('error', message || 'Something went wrong', title),
  info: (message: string, title?: string) => push('info', message, title),
  warning: (message: string, title?: string) => push('warning', message, title),
}

export interface ConfirmOptions {
  title: string
  message?: string
  confirmLabel?: string
  cancelLabel?: string
  danger?: boolean
}

export function confirmDialog(opts: ConfirmOptions): Promise<boolean> {
  return new Promise((resolve) => {
    dialogs = [
      ...dialogs,
      {
        id: nextId++,
        mode: 'confirm',
        title: opts.title,
        message: opts.message,
        confirmLabel: opts.confirmLabel || 'Confirm',
        cancelLabel: opts.cancelLabel || 'Cancel',
        danger: !!opts.danger,
        defaultValue: '',
        multiline: false,
        resolve,
      },
    ]
    emit()
  })
}

export interface PromptOptions extends ConfirmOptions {
  defaultValue?: string
  placeholder?: string
  multiline?: boolean
}

export function promptDialog(opts: PromptOptions): Promise<string | null> {
  return new Promise((resolve) => {
    dialogs = [
      ...dialogs,
      {
        id: nextId++,
        mode: 'prompt',
        title: opts.title,
        message: opts.message,
        confirmLabel: opts.confirmLabel || 'OK',
        cancelLabel: opts.cancelLabel || 'Cancel',
        danger: !!opts.danger,
        defaultValue: opts.defaultValue || '',
        placeholder: opts.placeholder,
        multiline: !!opts.multiline,
        resolve,
      },
    ]
    emit()
  })
}

function closeDialog(d: DialogRequest, value: any) {
  dialogs = dialogs.filter((x) => x.id !== d.id)
  emit()
  d.resolve(value)
}

const toastStyle: Record<ToastKind, { icon: typeof Info; ring: string; iconColor: string }> = {
  success: { icon: CheckCircle2, ring: 'border-emerald-500/30', iconColor: 'text-emerald-500' },
  error: { icon: XCircle, ring: 'border-rose-500/30', iconColor: 'text-rose-500' },
  warning: { icon: AlertTriangle, ring: 'border-amber-500/30', iconColor: 'text-amber-500' },
  info: { icon: Info, ring: 'border-sky-500/30', iconColor: 'text-sky-500' },
}

function DialogView({ d }: { d: DialogRequest }) {
  const [value, setValue] = useState(d.defaultValue)
  const inputRef = useRef<HTMLInputElement & HTMLTextAreaElement>(null)
  const confirmRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (d.mode === 'prompt') {
      inputRef.current?.focus()
      inputRef.current?.select()
    } else {
      confirmRef.current?.focus()
    }
  }, [d])

  const cancel = () => closeDialog(d, d.mode === 'confirm' ? false : null)
  const accept = () => closeDialog(d, d.mode === 'confirm' ? true : value)

  return (
    <div
      className="fixed inset-0 z-[110] flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-sm animate-[fadeIn_120ms_ease-out]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) cancel()
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.stopPropagation()
          cancel()
        } else if (e.key === 'Enter' && !(d.multiline && !e.ctrlKey && !e.metaKey)) {
          e.preventDefault()
          accept()
        }
      }}
    >
      <div
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={`dlg-title-${d.id}`}
        className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4"
      >
        <div className="flex items-start gap-3">
          <div
            className={`w-9 h-9 rounded-xl flex items-center justify-center flex-shrink-0 ${
              d.danger ? 'bg-rose-500/10 text-rose-500' : 'bg-sky-500/10 text-sky-500'
            }`}
          >
            {d.danger ? <AlertTriangle className="w-5 h-5" /> : <Info className="w-5 h-5" />}
          </div>
          <div className="space-y-1 min-w-0">
            <h3 id={`dlg-title-${d.id}`} className="text-sm font-bold text-slate-900 dark:text-white">
              {d.title}
            </h3>
            {d.message && <p className="text-xs text-slate-500 dark:text-slate-400 whitespace-pre-line break-words">{d.message}</p>}
          </div>
        </div>
        {d.mode === 'prompt' &&
          (d.multiline ? (
            <textarea
              ref={inputRef}
              rows={4}
              value={value}
              placeholder={d.placeholder}
              onChange={(e) => setValue(e.target.value)}
              className="w-full bg-white/60 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-500"
            />
          ) : (
            <input
              ref={inputRef}
              value={value}
              placeholder={d.placeholder}
              onChange={(e) => setValue(e.target.value)}
              className="w-full bg-white/60 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-xl px-3 py-2 text-xs text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/30 focus:border-sky-500"
            />
          ))}
        <div className="flex justify-end gap-2 pt-1">
          <button onClick={cancel} className="btn-secondary text-xs px-4 py-2">
            {d.cancelLabel}
          </button>
          <button
            ref={confirmRef}
            onClick={accept}
            className={
              d.danger
                ? 'text-xs px-4 py-2 rounded-xl font-semibold bg-rose-600 hover:bg-rose-700 text-white transition-colors'
                : 'btn-gradient text-xs px-4 py-2'
            }
          >
            {d.confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

/** Mount once near the root of the app. */
export function FeedbackHost() {
  const [, force] = useState(0)
  useEffect(() => {
    const l = () => force((n) => n + 1)
    listeners.add(l)
    return () => {
      listeners.delete(l)
    }
  }, [])

  return (
    <>
      <div
        aria-live="polite"
        aria-atomic="false"
        className="fixed top-4 right-4 z-[120] flex flex-col gap-2 w-[calc(100vw-2rem)] max-w-sm pointer-events-none"
      >
        {toasts.map((t) => {
          const s = toastStyle[t.kind]
          const Icon = s.icon
          return (
            <div
              key={t.id}
              role={t.kind === 'error' ? 'alert' : 'status'}
              className={`pointer-events-auto flex items-start gap-3 p-3.5 rounded-xl border ${s.ring} bg-white/95 dark:bg-slate-900/95 backdrop-blur-xl shadow-lg animate-[toastIn_160ms_ease-out]`}
            >
              <Icon className={`w-[18px] h-[18px] mt-0.5 flex-shrink-0 ${s.iconColor}`} />
              <div className="flex-1 min-w-0">
                {t.title && <p className="text-xs font-bold text-slate-900 dark:text-white">{t.title}</p>}
                <p className="text-xs text-slate-600 dark:text-slate-300 whitespace-pre-line break-words">{t.message}</p>
              </div>
              <button
                onClick={() => dismissToast(t.id)}
                aria-label="Dismiss"
                className="text-slate-400 hover:text-slate-600 dark:hover:text-white flex-shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )
        })}
      </div>
      {dialogs.length > 0 && <DialogView key={dialogs[0].id} d={dialogs[0]} />}
    </>
  )
}
