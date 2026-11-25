import { createSlice, type PayloadAction } from '@reduxjs/toolkit'

// The logged-in user as the API returns it. The JWT itself stays in an
// httpOnly cookie that JavaScript cannot read, so it is never stored here.
export type User = {
  id: string
  email: string
}

type AuthState = {
  user: User | null
}

const initialState: AuthState = {
  user: null,
}

// Auth state: who is logged in. Sign-up and log-in calls arrive with Trello card 2.
const authSlice = createSlice({
  name: 'auth',
  initialState,
  reducers: {
    loggedIn(state, action: PayloadAction<User>) {
      state.user = action.payload
    },
    loggedOut(state) {
      state.user = null
    },
  },
})

export const { loggedIn, loggedOut } = authSlice.actions
export default authSlice.reducer
