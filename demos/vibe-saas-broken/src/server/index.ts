import { createShowcaseServer } from './app.js'

const port = Number.parseInt(process.env.PORT ?? '4173', 10)
const host = process.env.HOST ?? '0.0.0.0'

const server = createShowcaseServer()

server.listen(port, host, () => {
  console.log(
    `[demo-vibe-saas-broken] SYNTHETIC DEMO FIXTURE listening on http://${host}:${port}`
  )
})

function shutdown(): void {
  server.close(() => {
    process.exit(0)
  })
}

process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)
