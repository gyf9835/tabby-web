import { Component } from '@angular/core'
import { HttpErrorResponse, HttpClient } from '@angular/common/http'
import { faGithub, faGitlab, faGoogle, faMicrosoft, faOpenid, IconDefinition } from '@fortawesome/free-brands-svg-icons'
import { faKey } from '@fortawesome/free-solid-svg-icons'
import { LoginService, CommonService } from 'src/common'

interface Provider {
  id: string
  name: string
  icon: string
  cls: string
}

interface AuthConfig {
  providers: Provider[]
  local_auth?: {
    enabled: boolean
    registration_enabled: boolean
  }
}

// Map icon names from backend to FontAwesome icons
const iconMap: Partial<Record<string, IconDefinition>> = {
  github: faGithub,
  gitlab: faGitlab,
  google: faGoogle,
  microsoft: faMicrosoft,
  openid: faOpenid,  // Used for generic OIDC providers (Authentik, Authelia, Keycloak, etc.)
  key: faKey,  // Used for Auth0 and other providers without brand icons
}

const LOCKED_MESSAGE = 'Too many failed attempts. This account is temporarily locked.'

@Component({
  selector: 'login',
  templateUrl: './login.component.pug',
  styleUrls: ['./login.component.scss'],
})
export class LoginComponent {
  loggedIn: any
  ready = false

  providers: (Provider & { faIcon: IconDefinition })[] = []
  localAuthEnabled = false
  registrationEnabled = false

  // local auth form state
  registerMode = false
  username = ''
  email = ''
  password = ''
  busy = false
  error = ''
  fieldErrors: Record<string, string> = {}
  locked = false

  constructor (
    private http: HttpClient,
    private loginService: LoginService,
    public commonService: CommonService,
  ) { }

  async ngOnInit () {
    // Fetch available providers from backend
    try {
      const config = await this.http.get<AuthConfig>('/api/1/auth/providers').toPromise()
      this.providers = (config?.providers ?? [])
        // The password form is rendered separately below.
        .filter(p => p.id !== 'local')
        .map(p => ({ ...p, faIcon: iconMap[p.icon] ?? faKey }))
      this.localAuthEnabled = !!config?.local_auth?.enabled
      this.registrationEnabled = !!config?.local_auth?.registration_enabled
    } catch {
      // Fallback to empty list if API fails
      this.providers = []
    }

    await this.loginService.ready$.toPromise()
    this.loggedIn = !!this.loginService.user
    this.ready = true
  }

  toggleMode (): void {
    this.registerMode = !this.registerMode
    this.error = ''
    this.fieldErrors = {}
  }

  async submitLocalAuth (): Promise<void> {
    if (this.busy) {
      return
    }

    this.error = ''
    this.fieldErrors = {}

    const username = this.username.trim()
    const email = this.email.trim()

    const missing: Record<string, string> = {}
    if (!username) {
      missing.username = 'Please enter a username.'
    }
    if (this.registerMode && !email) {
      missing.email = 'Please enter your e-mail.'
    }
    if (!this.password) {
      missing.password = 'Please enter your password.'
    }
    if (Object.keys(missing).length) {
      this.fieldErrors = missing
      return
    }

    this.busy = true
    try {
      if (this.registerMode) {
        await this.loginService.register(username, email, this.password)
      } else {
        await this.loginService.loginWithPassword(username, this.password)
      }
      // The login page lives at /login and the app at /, so go there rather
      // than reloading the login view.
      window.location.assign('/')
    } catch (e) {
      this.handleError(e)
    } finally {
      this.busy = false
    }
  }

  private handleError (e: unknown): void {
    const response = e instanceof HttpErrorResponse ? e : null

    if (response?.status === 429) {
      this.locked = true
      this.error = response.error?.error || LOCKED_MESSAGE
      return
    }
    if (response?.status === 403) {
      this.error = response.error?.error || 'Not allowed.'
      return
    }
    if (response?.error?.errors) {
      this.fieldErrors = response.error.errors
      return
    }

    this.error = response?.error?.error || 'Login failed. Please try again.'
  }
}
