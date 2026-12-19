import { BrowserRouter, Routes, Route, useLocation } from 'react-router-dom'
import { useEffect } from 'react'
import { Toaster } from 'react-hot-toast'
import { AnimatePresence, motion } from 'framer-motion'
import Home from './pages/Home'
import Analyze from './pages/Analyze'
import TrustPassport from './pages/TrustPassport'
import FullGraph from './pages/FullGraph'
import SharedResult from './pages/SharedResult'
import CompareCases from './pages/CompareCases'
import FamilyShield from './pages/FamilyShield'
import Login from './pages/Login'
import Register from './pages/Register'
import ForgotPassword from './pages/ForgotPassword'
import ResetPassword from './pages/ResetPassword'
import AuthCallback from './pages/AuthCallback'
import Profile from './pages/Profile'
import AcceptInvitation from './pages/AcceptInvitation'
import NotFound from './pages/NotFound'
import Navbar from './components/Navbar'
import ProtectedRoute from './components/ProtectedRoute'
import ErrorBoundary from './components/ErrorBoundary'
import ParticleBackground from './components/ParticleBackground'
import { LanguageProvider } from './context/LanguageContext'
import { AuthProvider } from './context/AuthContext'

function ScrollToTop() {
  const { pathname } = useLocation()
  useEffect(() => { window.scrollTo(0, 0) }, [pathname])
  return null
}

function AnimatedRoutes() {
  const location = useLocation()
  return (
    <AnimatePresence mode="wait">
      <motion.div
        key={location.pathname}
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -8 }}
        transition={{ duration: 0.2, ease: 'easeOut' }}
      >
        <Routes location={location}>
          <Route path="/"                   element={<Home />} />
          <Route path="/login"              element={<Login />} />
          <Route path="/register"           element={<Register />} />
          <Route path="/forgot-password"    element={<ForgotPassword />} />
          <Route path="/reset-password"     element={<ResetPassword />} />
          <Route path="/auth/callback"      element={<AuthCallback />} />
          <Route path="/graph"              element={<FullGraph />} />
          <Route path="/compare"            element={<CompareCases />} />
          <Route path="/shared/:id"         element={<SharedResult />} />
          <Route path="/analyze"            element={<ProtectedRoute><Analyze /></ProtectedRoute>} />
          <Route path="/result/:id"         element={<ProtectedRoute><TrustPassport /></ProtectedRoute>} />
          <Route path="/family-shield"      element={<ProtectedRoute><FamilyShield /></ProtectedRoute>} />
          <Route path="/profile"            element={<ProtectedRoute><Profile /></ProtectedRoute>} />
          <Route path="/invitations/accept" element={<ProtectedRoute><AcceptInvitation /></ProtectedRoute>} />
          <Route path="*"                   element={<NotFound />} />
        </Routes>
      </motion.div>
    </AnimatePresence>
  )
}

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <LanguageProvider>
          <BrowserRouter>
            <div className="min-h-screen bg-[#f8fafc] text-slate-900 font-sans antialiased selection:bg-orange-100 selection:text-orange-950 relative cyber-grid">
              <ParticleBackground />
              <Navbar />
              <ScrollToTop />
              <AnimatedRoutes />
              <Toaster
                position="top-right"
                toastOptions={{
                  style: {
                    background: '#ffffff',
                    color: '#1c1917',
                    border: '1px solid #e5dfd5',
                    boxShadow: '0 10px 25px -5px rgba(28, 25, 23, 0.08), 0 8px 10px -6px rgba(28, 25, 23, 0.04)',
                    borderRadius: '12px',
                    fontSize: '13px',
                    fontWeight: 500,
                  },
                }}
              />
            </div>
          </BrowserRouter>
        </LanguageProvider>
      </AuthProvider>
    </ErrorBoundary>
  )
}
