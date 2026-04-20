// Copyright (c) 2024 Marten Richter or other contributers (see commit). All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef WT_HTTP3_NODE_PROOF_SOURCE_H
#define WT_HTTP3_NODE_PROOF_SOURCE_H

#include <list>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <napi.h>

#include "absl/strings/string_view.h"
#include "quiche/quic/core/crypto/certificate_view.h"
#include "quiche/quic/core/crypto/proof_source.h"
#include "quiche/quic/core/crypto/proof_source_x509.h"
#include "quiche/common/platform/api/quiche_reference_counted.h"

namespace quic
{

  // Per-SNI certificate entry held in the cache.
  struct SniCacheEntry
  {
    quiche::QuicheReferenceCountedPointer<ProofSource::Chain> chain;
    // CertificatePrivateKey is moveable but not copyable; unique_ptr makes
    // the entry itself moveable so it can live in a map value.
    std::unique_ptr<CertificatePrivateKey> key;
  };

  // Forward declaration for the handle.
  class Http3NodeProofSource;

  // Per-connection handle from Http3NodeProofSource::CreateProofSourceHandle().
  // Implements SelectCertificate (possibly async via Promise) and ComputeSignature.
  // NOTE: The exact virtual method signatures of ProofSourceHandle and
  //       ProofSourceHandleCallback are tied to the quiche version used; verify
  //       against quiche/quic/core/crypto/proof_source.h at build time.
  class Http3NodeProofSourceHandle : public ProofSourceHandle
  {
  public:
    Http3NodeProofSourceHandle(ProofSourceHandleCallback *callback,
                               Http3NodeProofSource *proof_source);
    ~Http3NodeProofSourceHandle() override;

    void CloseHandle() override;

    // Invokes the JS SNI callback (sync or via Promise) and delivers the
    // selected certificate chain to the TLS handshaker.
    QuicAsyncStatus SelectCertificate(
        const QuicSocketAddress &server_address,
        const QuicSocketAddress &client_address,
        const QuicConnectionId &original_connection_id,
        absl::string_view ssl_capabilities,
        const std::string &hostname,
        const SSL_CLIENT_HELLO &client_hello,
        const std::string &alpn,
        std::optional<std::string> alps,
        const std::vector<uint8_t> &quic_transport_params,
        const std::optional<std::vector<uint8_t>> &early_data_context,
        const QuicSSLConfig &ssl_config,
        bool disable_alps_explicit_codepoint) override;

    // Signs using the cached private key selected during SelectCertificate.
    QuicAsyncStatus ComputeSignature(
        const QuicSocketAddress &server_address,
        const QuicSocketAddress &client_address,
        const std::string &hostname,
        uint16_t signature_algorithm,
        absl::string_view in,
        size_t max_signature_size) override;

    // Called by async Promise continuations to deliver the cert selection result.
    // These are public because lambdas cannot access protected/private members.
    void DeliverSelectResult(
        bool ok,
        const quiche::QuicheReferenceCountedPointer<ProofSource::Chain> &chain,
        const CertificatePrivateKey *key,
        bool is_sync,
        bool cert_matched_sni);
    void DeliverSelectFailure(bool is_sync);

  protected:
    ProofSourceHandleCallback *callback() override;

  private:
    // Set to nullptr in CloseHandle(); matches quiche DefaultProofSourceHandle.
    ProofSourceHandleCallback *callback_;
    // Non-owning pointer to the parent ProofSource.  Cleared in CloseHandle().
    Http3NodeProofSource *proof_source_;

    // Set to true when CloseHandle() is called so pending Promise continuations
    // know not to touch the (potentially dangling) callback pointer.
    // Also stored in alive_flag_ so the async lambdas can read it.
    bool closed_;

    // Shared flag owned jointly by this handle and any pending async lambdas.
    // Set to false in CloseHandle() before the lambdas can fire.
    std::shared_ptr<bool> alive_flag_;

    // The private key selected during SelectCertificate for the current
    // connection (non-owning pointer into the parent's cache).
    const CertificatePrivateKey *selected_key_;
  };

  // ProofSource implementation that wraps ProofSourceX509 (the fallback) and
  // adds an optional JS SNI callback for per-handshake certificate selection.
  //
  // When SNICallback is absent, all calls are forwarded to the fallback – the
  // behaviour is byte-identical to using ProofSourceX509 directly.
  //
  // Cache: SniCacheEntry values are stored in an LRU map keyed by server name.
  // The default (fallback) cert/key is stored under an internal non-SNI key so
  // empty ClientHello SNI still runs SNICallback (see DefaultCertCacheKey in .cc).
  //
  // Thread safety: all methods are called on the Node.js main thread.
  class Http3NodeProofSource : public ProofSource
  {
    friend class Http3NodeProofSourceHandle;

  public:
    // Creates an Http3NodeProofSource.
    // |fallback| is the ProofSourceX509 used when the callback returns
    // null/undefined or when there is no callback.
    // |default_chain| and |default_key| are the default cert+key, stored under
    // an internal cache key so ComputeSignature can always find a key.
    // |sni_callback| is the JS callback (may be empty / undefined).
    // |cache_max| is the maximum number of SNI entries to cache.
    Http3NodeProofSource(
        std::unique_ptr<ProofSourceX509> fallback,
        quiche::QuicheReferenceCountedPointer<ProofSource::Chain> default_chain,
        std::unique_ptr<CertificatePrivateKey> default_key,
        Napi::Function sni_callback,
        size_t cache_max);

    ~Http3NodeProofSource() override;

    std::unique_ptr<ProofSourceHandle> CreateProofSourceHandle(
        ProofSourceHandleCallback *callback) override;

    // --- ProofSource interface (GQUIC / fallback path) ---

    void GetProof(
        const QuicSocketAddress &server_address,
        const QuicSocketAddress &client_address,
        const std::string &hostname,
        const std::string &server_config,
        QuicTransportVersion transport_version,
        absl::string_view chlo_hash,
        std::unique_ptr<Callback> callback) override;

    quiche::QuicheReferenceCountedPointer<Chain> GetCertChain(
        const QuicSocketAddress &server_address,
        const QuicSocketAddress &client_address,
        const std::string &hostname,
        bool *cert_matched_sni) override;

    void ComputeTlsSignature(
        const QuicSocketAddress &server_address,
        const QuicSocketAddress &client_address,
        const std::string &hostname,
        uint16_t signature_algorithm,
        absl::string_view in,
        std::unique_ptr<SignatureCallback> callback) override;

    QuicSignatureAlgorithmVector SupportedTlsSignatureAlgorithms() const override;

    ProofSource::TicketCrypter *GetTicketCrypter() override;

    // Clears one (if |hostname| is non-empty) or all SNI cache entries.
    // The default cert (internal key) is never evicted here.
    void ClearSniCache(const std::string &hostname);

  private:
    // Looks up an existing cache entry.  Returns nullptr if not found.
    const SniCacheEntry *LookupCache(const std::string &hostname) const;

    // Inserts or updates a cache entry, evicting the LRU entry if needed.
    // Ownership of |entry| is taken.
    void InsertCache(const std::string &hostname, SniCacheEntry entry);

    // Parses a PEM cert string and PEM key string and creates a SniCacheEntry.
    // Returns nullopt on parse failure.
    static std::optional<SniCacheEntry> ParsePem(const std::string &cert_pem,
                                                  const std::string &key_pem);

    // --- State ---

    std::unique_ptr<ProofSourceX509> fallback_;
    Napi::FunctionReference sni_callback_;
    size_t cache_max_;

    // LRU cache: front of list = most recently used.
    using LruList = std::list<std::string>;
    using CacheMap = std::unordered_map<std::string, std::pair<LruList::iterator, SniCacheEntry>>;
    LruList lru_list_;
    CacheMap cache_map_;
  };

} // namespace quic

#endif // WT_HTTP3_NODE_PROOF_SOURCE_H
