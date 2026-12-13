import { useEffect, useState } from "react"
import { useNavigate } from "react-router"

import { HugeiconsIcon } from "@hugeicons/react"
import {
  EyeIcon,
  EyeOffIcon,
  LockKeyIcon,
  Mail02Icon,
} from "@hugeicons/core-free-icons"
import { LogInIcon } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { ThemeToggle } from "@/components/theme-toggle"
import { Logo } from "@/components/logo"
import {
  lazycatAuthSessionStorageKey,
  useAuthStore,
  type ExternalAuthPayload,
} from "@/store/auth"

type LazycatOIDCConfig = {
  enabled: boolean
  passwordLoginEnabled: boolean
  loginUrl?: string
}

export function LoginPage() {
  const navigate = useNavigate()
  const login = useAuthStore((s) => s.login)
  const completeExternalLogin = useAuthStore((s) => s.completeExternalLogin)

  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [lazycatLoginUrl, setLazycatLoginUrl] = useState<string | null>(null)
  const [lazycatLoading, setLazycatLoading] = useState(false)
  const [passwordLoginEnabled, setPasswordLoginEnabled] = useState(false)
  const [lazycatConfigLoaded, setLazycatConfigLoaded] = useState(false)
  const [lazycatConfigError, setLazycatConfigError] = useState<string | null>(
    null
  )

  useEffect(() => {
    const rawPayload = window.sessionStorage.getItem(
      lazycatAuthSessionStorageKey
    )
    if (!rawPayload) return

    window.sessionStorage.removeItem(lazycatAuthSessionStorageKey)
    try {
      completeExternalLogin(JSON.parse(rawPayload) as ExternalAuthPayload)
      navigate("/dashboard", { replace: true })
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Lazycat login failed"
      window.setTimeout(() => setError(message), 0)
    }
  }, [completeExternalLogin, navigate])

  useEffect(() => {
    const controller = new AbortController()

    async function loadLazycatConfig() {
      try {
        const response = await fetch("/api/lazycat/oidc/config", {
          headers: { accept: "application/json" },
          signal: controller.signal,
        })
        if (!response.ok) {
          throw new Error("Could not load sign-in configuration.")
        }

        const config = (await response.json()) as LazycatOIDCConfig
        setPasswordLoginEnabled(config.passwordLoginEnabled === true)
        setLazycatConfigError(null)
        if (config.enabled && config.loginUrl) {
          setLazycatLoginUrl(config.loginUrl)
        } else if (config.enabled) {
          setLazycatConfigError("Lazycat OIDC login is not ready.")
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setPasswordLoginEnabled(false)
          setLazycatConfigError(
            err instanceof Error
              ? err.message
              : "Could not load sign-in configuration."
          )
        }
      } finally {
        if (!controller.signal.aborted) {
          setLazycatConfigLoaded(true)
        }
      }
    }

    void loadLazycatConfig()

    return () => controller.abort()
  }, [])

  const handleLazycatLogin = () => {
    if (!lazycatLoginUrl) return
    setLazycatLoading(true)
    window.location.assign(lazycatLoginUrl)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!passwordLoginEnabled) return

    setError(null)
    setLoading(true)
    try {
      await login(email, password)
      navigate("/dashboard", { replace: true })
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed")
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="relative flex min-h-svh items-center justify-center overflow-hidden bg-background p-6">
      {/* Decorative background */}
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 -z-10 opacity-60 [background:radial-gradient(60%_50%_at_50%_0%,oklch(0.7_0.15_300)_0%,transparent_60%)] dark:[background:radial-gradient(60%_50%_at_50%_0%,oklch(0.4_0.15_300)_0%,transparent_60%)]"
      />

      <div className="absolute top-4 right-4">
        <ThemeToggle />
      </div>

      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center text-center">
          <Logo className="mb-4 size-12" />
          <h1 className="text-2xl font-semibold tracking-tight">
            Welcome back
          </h1>
          <p className="mt-1.5 text-sm text-muted-foreground">
            Sign in to your personal workspace
          </p>
        </div>

        <form
          onSubmit={handleSubmit}
          className="rounded-4xl bg-card p-6 shadow-sm ring-1 ring-border"
        >
          <div className="flex flex-col gap-4">
            {lazycatLoginUrl && (
              <Button
                type="button"
                variant="outline"
                className="w-full"
                disabled={lazycatLoading}
                onClick={handleLazycatLogin}
              >
                <LogInIcon data-icon="inline-start" className="size-4" />
                {lazycatLoading
                  ? "Opening Lazycat OIDC..."
                  : "Sign in with Lazycat OIDC"}
              </Button>
            )}

            {passwordLoginEnabled && (
              <>
                {lazycatLoginUrl && (
                  <div className="flex items-center gap-3 text-xs text-muted-foreground">
                    <div className="h-px flex-1 bg-border" />
                    <span>or</span>
                    <div className="h-px flex-1 bg-border" />
                  </div>
                )}

                <div className="flex flex-col gap-2">
                  <label htmlFor="email" className="text-sm font-medium">
                    Email
                  </label>
                  <div className="relative">
                    <HugeiconsIcon
                      icon={Mail02Icon}
                      strokeWidth={2}
                      className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
                    />
                    <Input
                      id="email"
                      type="email"
                      required
                      autoComplete="email"
                      placeholder="you@example.com"
                      className="pl-9"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                    />
                  </div>
                </div>

                <div className="flex flex-col gap-2">
                  <label htmlFor="password" className="text-sm font-medium">
                    Password
                  </label>
                  <div className="relative">
                    <HugeiconsIcon
                      icon={LockKeyIcon}
                      strokeWidth={2}
                      className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
                    />
                    <Input
                      id="password"
                      type={showPassword ? "text" : "password"}
                      required
                      autoComplete="current-password"
                      placeholder="••••••••"
                      className="px-9"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute top-1/2 right-3 -translate-y-1/2 text-muted-foreground transition-colors hover:text-foreground"
                      aria-label={
                        showPassword ? "Hide password" : "Show password"
                      }
                    >
                      <HugeiconsIcon
                        icon={showPassword ? EyeOffIcon : EyeIcon}
                        strokeWidth={2}
                        className="size-4"
                      />
                    </button>
                  </div>
                </div>
              </>
            )}

            {(error || lazycatConfigError) && (
              <p className="text-sm text-destructive" role="alert">
                {error || lazycatConfigError}
              </p>
            )}

            {!lazycatConfigLoaded && (
              <Button type="button" className="mt-1 w-full" disabled>
                Checking sign-in...
              </Button>
            )}

            {passwordLoginEnabled && (
              <>
                <Button
                  type="submit"
                  className="mt-1 w-full"
                  disabled={loading}
                >
                  {loading ? "Signing in..." : "Sign in"}
                </Button>

                <p className="text-center text-xs text-muted-foreground">
                  Accounts are created by your workspace administrator.
                </p>
              </>
            )}
          </div>
        </form>
      </div>
    </div>
  )
}
