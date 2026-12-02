import router from '@adonisjs/core/services/router'

const HomeController = () => import('#controllers/home_controller')
const HealthController = () => import('#controllers/health_controller')

router.get('/', [HomeController, 'index'])
router.get('/health', [HealthController, 'index'])
