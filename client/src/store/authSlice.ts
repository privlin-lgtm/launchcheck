import { createAsyncThunk, createSlice, isAnyOf } from '@reduxjs/toolkit'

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

// Call an /api/auth route. GET without a body, POST with one.
// On failure, throw the server's own error message so the form can show it.
async function authApi<T>(path: string, body?: Credentials | object): Promise<T> {
  const res = await fetch(
    `/api/auth/${path}`,
    body && {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    },
  )
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.error ?? `Request failed (${res.status})`)
  return data as T
}

// On page load: ask the API who the cookie belongs to. user is null when nobody is logged in.
export const fetchMe = createAsyncThunk('auth/fetchMe', async () => {
  const { user } = await authApi<{ user: User | null }>('me')
  return user
})

export const signup = createAsyncThunk('auth/signup', async (creds: Credentials) => {
  const { user } = await authApi<{ user: User }>('signup', creds)
  return user
})

export const login = createAsyncThunk('auth/login', async (creds: Credentials) => {
  const { user } = await authApi<{ user: User }>('login', creds)
  return user
})

// The server clears the cookie; JavaScript cannot, because it is httpOnly.
export const logout = createAsyncThunk('auth/logout', async () => {
  await authApi<void>('logout', {})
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
      .addMatcher(isAnyOf(signup.fulfilled, login.fulfilled), (state, action) => {
        state.user = action.payload
      })
  },
})

export default authSlice.reducer
