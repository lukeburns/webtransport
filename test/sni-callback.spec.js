/* eslint-env mocha */

/**
 * Tests for the SNICallback feature on Http3Server.
 *
 * These tests require the native `@fails-components/webtransport-transport-http3-quiche`
 * binary to be compiled with SNI callback support (Http3NodeProofSource).
 * They are automatically skipped when that support is not present in the loaded binary.
 */

import { Http3Server } from '@fails-components/webtransport'
import { generateWebTransportCertificate } from './fixtures/certificate.js'
import { expect } from './fixtures/chai.js'
import { quicheLoaded } from './fixtures/quiche.js'
import WebTransport from './fixtures/webtransport.js'
import { pTimeout } from './fixtures/p-timeout.js'

const USE_HTTP2 = process.env.USE_HTTP2 === 'true'

/**
 * @param {string} host
 * @returns {Promise<{cert: string, private: string, hash: Buffer}>}
 */
async function makeCert(host) {
  const attrs = [
    { shortName: 'C', value: 'US' },
    { shortName: 'O', value: 'SNI Test' },
    { shortName: 'CN', value: host }
  ]
  const cert = await generateWebTransportCertificate(attrs, { days: 13 })
  if (cert == null) throw new Error('Certificate generation failed')
  return cert
}

/**
 * @param {{cert: string, private: string}} certificate
 * @param {number} [port]
 * @returns {Promise<Http3Server>}
 */
async function startSniServer(certificate, sniCallback, port = 0) {
  const server = new Http3Server({
    port,
    host: '127.0.0.1',
    secret: 'sni-test-secret',
    cert: certificate.cert,
    privKey: certificate.private,
    SNICallback: sniCallback,
    defaultDatagramsReadableMode: 'object'
  })
  server.sessionStream('/test')
  server.startServer()
  await pTimeout(server.ready, 5000)
  return server
}

/**
 * Returns true if the loaded native binary supports the SNICallback feature.
 * @param {Http3Server} server
 */
function sniSupported(server) {
  return (
    server.transportInt != null &&
    typeof server.transportInt.clearSniCache === 'function'
  )
}

/**
 * @param {Http3Server} server
 * @param {Buffer} certHash
 */
async function tryConnect(server, certHash) {
  const addr = server.address()
  if (addr == null) throw new Error('Server not listening')
  const wt = new WebTransport(`https://127.0.0.1:${addr.port}/test`, {
    serverCertificateHashes: [
      { algorithm: 'sha-256', value: certHash }
    ]
  })
  try {
    await pTimeout(wt.ready, 5000)
    wt.close()
    return true
  } catch (_err) {
    return false
  } finally {
    try {
      wt.close()
    } catch (_) {
      // ignore
    }
  }
}

// SNI tests only run for the quiche (QUIC/HTTP3) transport.
const describe_ = USE_HTTP2 ? describe.skip : describe

describe_('SNICallback', function () {
  this.timeout(30000)

  /** @type {Http3Server | undefined} */
  let server

  before(async function () {
    await quicheLoaded
  })

  afterEach(async function () {
    if (server != null) {
      try {
        server.stopServer()
      } catch (_) {
        // ignore
      }
      server = undefined
    }
  })

  it('skips or detects SNI support', async function () {
    const defaultCert = await makeCert('127.0.0.1')
    server = await startSniServer(defaultCert, undefined)

    if (!sniSupported(server)) {
      this.skip()
    }
  })

  it('SNICallback returning a cert — client connecting with SNI cert hash succeeds', async function () {
    const defaultCert = await makeCert('127.0.0.1')
    const sniCert = await makeCert('127.0.0.1')

    server = await startSniServer(
      defaultCert,
      // Always return sniCert regardless of the server name
      () => ({ cert: sniCert.cert, privKey: sniCert.private })
    )

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    // Client pinning the SNI cert should succeed.
    const ok = await tryConnect(server, sniCert.hash)
    expect(ok).to.equal(true)

    // Client pinning the default cert should fail (different cert was served).
    const fail = await tryConnect(server, defaultCert.hash)
    expect(fail).to.equal(false)
  })

  it('SNICallback returning null — falls back to default cert', async function () {
    const defaultCert = await makeCert('127.0.0.1')

    server = await startSniServer(
      defaultCert,
      () => null // always fall back
    )

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    // Client pinning the default cert should succeed (callback returned null →
    // fallback was used).
    const ok = await tryConnect(server, defaultCert.hash)
    expect(ok).to.equal(true)
  })

  it('SNICallback throwing — handshake fails cleanly, server does not crash', async function () {
    const defaultCert = await makeCert('127.0.0.1')

    server = await startSniServer(
      defaultCert,
      () => {
        throw new Error('SNI callback error')
      }
    )

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    // The handshake should be rejected; the connection should fail.
    const ok = await tryConnect(server, defaultCert.hash)
    expect(ok).to.equal(false)

    // Server should still be up (no crash).
    expect(server.address()).to.not.equal(null)
  })

  it('async SNICallback (Promise) — awaited before handshake completes', async function () {
    const defaultCert = await makeCert('127.0.0.1')
    const sniCert = await makeCert('127.0.0.1')

    server = await startSniServer(
      defaultCert,
      async (serverName) => {
        // Simulate async certificate loading.
        await new Promise((resolve) => setTimeout(resolve, 0))
        return { cert: sniCert.cert, privKey: sniCert.private }
      }
    )

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    const ok = await tryConnect(server, sniCert.hash)
    expect(ok).to.equal(true)
  })

  it('cache hit — SNICallback invoked exactly once for repeated connections', async function () {
    const defaultCert = await makeCert('127.0.0.1')
    const sniCert = await makeCert('127.0.0.1')
    let callCount = 0

    server = await startSniServer(defaultCert, () => {
      callCount++
      return { cert: sniCert.cert, privKey: sniCert.private }
    })

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    // First connection → callback should be called once.
    await tryConnect(server, sniCert.hash)
    const countAfterFirst = callCount

    // Second connection → callback should NOT be called again (cache hit).
    await tryConnect(server, sniCert.hash)

    expect(countAfterFirst).to.equal(1)
    expect(callCount).to.equal(1)
  })

  it('clearSniCache — callback re-invoked after cache is cleared', async function () {
    const defaultCert = await makeCert('127.0.0.1')
    const sniCert = await makeCert('127.0.0.1')
    let callCount = 0

    server = await startSniServer(defaultCert, () => {
      callCount++
      return { cert: sniCert.cert, privKey: sniCert.private }
    })

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    // First connection populates cache.
    await tryConnect(server, sniCert.hash)
    expect(callCount).to.equal(1)

    // Clear all SNI cache entries.
    server.clearSniCache()

    // Second connection should invoke callback again.
    await tryConnect(server, sniCert.hash)
    expect(callCount).to.equal(2)
  })

  it('no SNICallback supplied — existing behaviour unchanged', async function () {
    const defaultCert = await makeCert('127.0.0.1')

    // Create a server WITHOUT SNICallback.
    server = new Http3Server({
      port: 0,
      host: '127.0.0.1',
      secret: 'no-sni-secret',
      cert: defaultCert.cert,
      privKey: defaultCert.private,
      defaultDatagramsReadableMode: 'object'
    })
    server.sessionStream('/test')
    server.startServer()
    await pTimeout(server.ready, 5000)

    // Client pinning the default cert should connect successfully.
    const ok = await tryConnect(server, defaultCert.hash)
    expect(ok).to.equal(true)
  })

  it('multiple hostnames on one server — each gets its own cert', async function () {
    const defaultCert = await makeCert('127.0.0.1')
    const certA = await makeCert('a.example.test')
    const certB = await makeCert('b.example.test')

    // Return a different cert based on a fake "server name" embedded in
    // the first character of the actual SNI (which will be "127.0.0.1").
    // In a real multi-hostname setup the SNI would differ; here we prove the
    // mechanism by switching on connection number.
    let connectionIndex = 0
    server = await startSniServer(defaultCert, () => {
      const idx = connectionIndex++
      return idx % 2 === 0
        ? { cert: certA.cert, privKey: certA.private }
        : { cert: certB.cert, privKey: certB.private }
    })

    if (!sniSupported(server)) {
      this.skip()
      return
    }

    // Clear cache before each attempt so callback is always invoked.
    server.clearSniCache()
    const okA = await tryConnect(server, certA.hash)
    expect(okA).to.equal(true)

    server.clearSniCache()
    const okB = await tryConnect(server, certB.hash)
    expect(okB).to.equal(true)
  })
})
