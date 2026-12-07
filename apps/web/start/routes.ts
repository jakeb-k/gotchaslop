/// <reference path="../config/auth.ts" />

import router from '@adonisjs/core/services/router'
import { middleware } from '#start/kernel'
import {
  loginThrottle,
  registerThrottle,
  scanDispatchThrottle,
  verificationThrottle,
} from '#start/limiter'

const HomeController = () => import('#controllers/home_controller')
const HealthController = () => import('#controllers/health_controller')
const AuthPagesController = () => import('#controllers/auth_pages_controller')
const AuditsController = () => import('#controllers/audits_controller')
const SessionController = () => import('../app/auth/controllers/session_controller.js')
const TargetsController = () => import('../app/targets/controllers/targets_controller.js')
const ScansController = () => import('../app/scans/controllers/scans_controller.js')
const GithubWizardController = () => import('../app/github/controllers/github_wizard_controller.js')
const DispositionsController = () =>
  import('../app/dispositions/controllers/dispositions_controller.js')
const RemediationsController = () =>
  import('../app/remediations/controllers/remediations_controller.js')
const RotationAttestationsController = () =>
  import('../app/remediations/controllers/rotation_attestations_controller.js')

router.get('/', [HomeController, 'index'])
router.get('/health', [HealthController, 'index'])
router.get('/login', [AuthPagesController, 'login'])
router.get('/register', [AuthPagesController, 'register'])

router
  .group(() => {
    router.post('/register', [SessionController, 'register']).use(registerThrottle)
    router.post('/login', [SessionController, 'login']).use(loginThrottle)
    router.post('/logout', [SessionController, 'logout']).use(middleware.auth())
    router.get('/me', [SessionController, 'me']).use(middleware.auth())
  })
  .prefix('/auth')

router
  .group(() => {
    router.get('/audits', [AuditsController, 'hub'])
    router.get('/audits/targets/:id', [AuditsController, 'queue'])
    router.get('/audits/scans/:id', [AuditsController, 'dossier'])
    router.get('/audits/scans/:id/diff', [AuditsController, 'diff'])
    router.get('/targets/:id/rotations', [RotationAttestationsController, 'index'])
    router.post('/targets/:id/rotations', [RotationAttestationsController, 'store'])
    router.get('/findings/:id/dispositions', [DispositionsController, 'index'])
    router.post('/findings/:id/dispositions', [DispositionsController, 'store'])
    router.get('/findings/:id/remediations', [RemediationsController, 'index'])
    router.post('/findings/:id/remediations/plan', [RemediationsController, 'plan'])
    router
      .post('/findings/:id/remediations/pr', [RemediationsController, 'createPr'])
      .use(scanDispatchThrottle)
    router.get('/targets', [TargetsController, 'index'])
    router.post('/targets', [TargetsController, 'store'])
    router.get('/targets/:id', [TargetsController, 'show'])
    router.delete('/targets/:id', [ScansController, 'destroyTarget'])
    router.delete('/scans/:id', [ScansController, 'destroyScan'])
    router
      .post('/targets/:id/verifications', [TargetsController, 'requestVerification'])
      .use(verificationThrottle)
    router
      .post('/targets/:id/authorize', [TargetsController, 'authorizeScan'])
      .use(scanDispatchThrottle)
    router.post('/targets/:id/scans', [ScansController, 'store']).use(scanDispatchThrottle)
    router.get('/github/wizard/state', [GithubWizardController, 'state'])
    router
      .post('/github/wizard/oauth/verify', [GithubWizardController, 'verifyOAuth'])
      .use(verificationThrottle)
    router
      .post('/github/wizard/install', [GithubWizardController, 'install'])
      .use(verificationThrottle)
    router.get('/github/wizard/repos', [GithubWizardController, 'repos'])
    router.post('/github/wizard/link', [GithubWizardController, 'link']).use(verificationThrottle)
  })
  .use(middleware.auth())
