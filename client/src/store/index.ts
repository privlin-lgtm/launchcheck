import { configureStore } from '@reduxjs/toolkit'
import { useDispatch, useSelector } from 'react-redux'
import appsReducer from './appsSlice'
import authReducer from './authSlice'

// The single Redux store for the app. Each slice owns one part of the state.
// Scan reports stay in the Apps component (card 8): nothing else reads them, so no scan slice.
export const store = configureStore({
  reducer: {
    auth: authReducer,
    apps: appsReducer,
  },
})

// Types derived from the store, so components get full type checking.
export type RootState = ReturnType<typeof store.getState>
export type AppDispatch = typeof store.dispatch

// Typed versions of the react-redux hooks. Components use these, not the plain hooks.
export const useAppDispatch = useDispatch.withTypes<AppDispatch>()
export const useAppSelector = useSelector.withTypes<RootState>()
