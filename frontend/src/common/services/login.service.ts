import { AsyncSubject } from 'rxjs'
import { HttpClient } from '@angular/common/http'
import { Injectable } from '@angular/core'
import { User } from '../../api'


@Injectable({ providedIn: 'root' })
export class LoginService {
  user: User | null
  ready$ = new AsyncSubject<void>()

  constructor (private http: HttpClient) {
    this.init()
  }

  /** Log in with a username (or e-mail) and password. */
  async loginWithPassword (username: string, password: string): Promise<void> {
    this.user = (await this.http.post('/api/1/auth/local/login', {
      username,
      password,
    }).toPromise()) as User
    this.markReady()
  }

  /** Self-register a new account; logs the new user in. */
  async register (username: string, email: string, password: string): Promise<void> {
    this.user = (await this.http.post('/api/1/auth/local/register', {
      username,
      email,
      password,
    }).toPromise()) as User
    this.markReady()
  }

  async updateUser (): Promise<void> {
    if (!this.user) {
      return
    }
    await this.http.put('/api/1/user', this.user).toPromise()
  }

  private markReady (): void {
    if (!this.ready$.isStopped) {
      this.ready$.next()
      this.ready$.complete()
    }
  }

  private async init () {
    try {
      this.user = (await this.http.get('/api/1/user').toPromise()) as User
    } catch {
      this.user = null
    }

    this.markReady()
  }
}
