export function onInterrupt(cleanup) {
  function stop(code) {
    try {
      cleanup()
    } finally {
      process.exit(code)
    }
  }
  process.once('SIGINT', () => stop(130))
  process.once('SIGTERM', () => stop(143))
}
