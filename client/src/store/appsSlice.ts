// Redux slice for the user's app list: load, add and remove, through the API.
import { createAsyncThunk, createSlice } from '@reduxjs/toolkit'
import { api } from './api'
import { logout } from './authSlice'

// One app the user wants to scan, as the API returns it.
export type App = {
  id: string
  repo_url: string
  live_url: string
  // The optional Supabase project and the tables its check reads. The key is never sent back.
  supabase_url: string | null
  supabase_tables: string[] | null
  created_at: string
}

// Supabase fields are optional: all three or none (the server checks).
export type NewApp = {
  repo_url: string
  live_url: string
  supabase_url?: string
  supabase_key?: string
  supabase_tables?: string
}

type AppsState = {
  list: App[]
  // False until the first list arrives, so "no apps yet" is not shown while loading.
  loaded: boolean
  // Why loading the list failed, shown on the page instead of an empty list.
  loadError: string | null
}

const initialState: AppsState = { list: [], loaded: false, loadError: null }

// The logged-in user's apps. The server only ever returns the caller's own.
export const fetchApps = createAsyncThunk('apps/fetch', async () => {
  const { apps } = await api<{ apps: App[] }>('/api/apps')
  return apps
})

export const addApp = createAsyncThunk('apps/add', async (app: NewApp) => {
  const { app: created } = await api<{ app: App }>('/api/apps', { body: app })
  return created
})

export const removeApp = createAsyncThunk('apps/remove', async (id: string) => {
  await api<void>(`/api/apps/${id}`, { method: 'DELETE' })
  return id
})

// Apps state: changed only by the API's answers.
const appsSlice = createSlice({
  name: 'apps',
  initialState,
  reducers: {},
  extraReducers: (builder) => {
    builder
      // Start each load empty, so a list that arrived late for the previous user
      // (after log-out) is never shown to the next one.
      .addCase(fetchApps.pending, () => initialState)
      .addCase(fetchApps.fulfilled, (state, action) => {
        state.list = action.payload
        state.loaded = true
        state.loadError = null
      })
      .addCase(fetchApps.rejected, (state, action) => {
        state.loaded = true
        state.loadError = action.error.message ?? 'Unknown error'
      })
      // Newest first, matching the server's order.
      .addCase(addApp.fulfilled, (state, action) => {
        state.list.unshift(action.payload)
      })
      .addCase(removeApp.fulfilled, (state, action) => {
        state.list = state.list.filter((app) => app.id !== action.payload)
      })
      // Forget the apps on log-out, so the next user on this browser never sees them.
      .addCase(logout.fulfilled, () => initialState)
  },
})

export default appsSlice.reducer
