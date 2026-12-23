import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'

export function database(container, name, port) {
  assert.ok(container)
  function execute(command, args, input) {
    const result = spawnSync('docker', [
      'exec', ...(input ? ['-i'] : []), container, command, '-U', name, '-d', name, '-p', port, ...args,
    ], { input, maxBuffer: 64 * 1024 * 1024, timeout: 60000 })
    if (result.status !== 0) throw new Error(command + ' failed')
    return result.stdout
  }
  const query = sql => execute('psql', ['-XAt', '-v', 'ON_ERROR_STOP=1', '-c', sql]).toString().trim()
  const id = query('select system_identifier from pg_control_system()')
  assert.match(id, /^\d+$/)
  function restore(dump) {
    if (query("select count(*) from pg_class where relnamespace = 'public'::regnamespace") !== '0') {
      throw new Error('Target is populated')
    }
    execute('pg_restore', ['--exit-on-error', '--single-transaction'], dump)
  }
  return {
    id,
    dump: () => execute('pg_dump', ['-Fc']),
    testRestore(dump, source) {
      assert.notEqual(id, source.id)
      assert.throws(() => restore(dump.subarray(0, Math.floor(dump.length / 2))), /pg_restore failed/)
      restore(dump)
      assert.throws(() => restore(dump), /Target is populated/)
    },
  }
}
