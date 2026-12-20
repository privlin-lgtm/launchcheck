// Who is logged in: sign-up, log-in with a password or a passkey, log-out, and the "passkey on this device" note.
import { createAsyncThunk, createSlice, isAnyOf } from '@reduxjs/toolkit'
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser'
import { api } from './api'

// The logged-in user as the API returns it. The JWT itself stays in an
// httpOnly cookie that JavaScript cannot read, so it is never stored here.
export type User = {
  id: string
  email: string
}

type AuthState = {
  user: User | null
  // False until the first /api/auth/me answer, so the page does not flash
  // the log-in form at someone who is already logged in.
  checked: boolean
  // Why the login check failed (API asleep, database down...). Shown on the page,
  // so a logged-in user is never silently shown the log-in form.
  meError: string | null
}

const initialState: AuthState = {
  user: null,
  checked: false,
  meError: null,
}

type Credentials = { email: string; password: string }

// On page load: ask the API who the cookie belongs to. user is null when nobody is logged in.
export const fetchMe = createAsyncThunk('auth/fetchMe', async () => {
  const { user } = await api<{ user: User | null }>('/api/auth/me')
  return user
})

export const signup = createAsyncThunk('auth/signup', async (creds: Credentials) => {
  const { user } = await api<{ user: User }>('/api/auth/signup', { body: creds })
  return user
})

export const login = createAsyncThunk('auth/login', async (creds: Credentials) => {
  const { user } = await api<{ user: User }>('/api/auth/login', { body: creds })
  return user
})

// Browsers never tell a page which passkeys a device holds, so this browser keeps its own note
// when one is added or used here. Passkeys.tsx hides its Add button while a noted one is listed.
// 'platform' = the passkey is on this device, not on a USB key or a phone.
// Only the public credential ID is kept. If storage is blocked, the Add button just stays.
const passkeyNote = (id: string) => `passkey-here:${id}`
export function notePasskeyHere(response: { id: string; authenticatorAttachment?: string }) {
  if (response.authenticatorAttachment !== 'platform') return
  try {
    localStorage.setItem(passkeyNote(response.id), '1')
  } catch {
    // Storage blocked: a log-in or add that worked must not fail over this.
  }
}
export function isPasskeyHere(id: string) {
  try {
    return localStorage.getItem(passkeyNote(id)) !== null
  } catch {
    return false
  }
}

// Log in with a passkey, no email or password: the server sends a challenge, the browser asks
// the user to pick a passkey and signs it, and the server checks the signature and sets the
// same login cookie as the password log-in. A cancelled browser prompt rejects with its reason.
export const passkeyLogin = createAsyncThunk('auth/passkeyLogin', async () => {
  const optionsJSON = await api<PublicKeyCredentialRequestOptionsJSON>('/api/auth/passkey/login/options', {
    method: 'POST',
  })
  const response = await startAuthentication({ optionsJSON })
  const { user } = await api<{ user: User }>('/api/auth/passkey/login/verify', { body: response })
  notePasskeyHere(response)
  return user
})

// The server clears the cookie; JavaScript cannot, because it is httpOnly.
export const logout = createAsyncThunk('auth/logout', async () => {
  await api<void>('/api/auth/logout', { method: 'POST' })
})

// Auth state: who is logged in. Only the API's answers change it.
const authSlice = createSlice({
  name: 'auth',
  initialState,
  reducers: {},
  extraReducers: (builder) => {
    builder
      .addCase(fetchMe.fulfilled, (state, action) => {
        state.user = action.payload
        state.checked = true
        state.meError = null
      })
      .addCase(fetchMe.rejected, (state, action) => {
        state.user = null
        state.checked = true
        state.meError = action.error.message ?? 'Unknown error'
      })
      .addCase(logout.fulfilled, (state) => {
        state.user = null
      })
      .addMatcher(isAnyOf(signup.fulfilled, login.fulfilled, passkeyLogin.fulfilled), (state, action) => {
        state.user = action.payload
      })
  },
})

export default authSlice.reducer
