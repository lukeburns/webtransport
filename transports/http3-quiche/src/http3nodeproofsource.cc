// Copyright (c) 2024 Marten Richter or other contributers (see commit). All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "src/http3nodeproofsource.h"

#include <sstream>

#include "absl/strings/string_view.h"

namespace quic
{

  // ---------------------------------------------------------------------------
  // Http3NodeProofSource — helpers
  // ---------------------------------------------------------------------------

  // static
  std::optional<SniCacheEntry> Http3NodeProofSource::ParsePem(
      const std::string &cert_pem,
      const std::string &key_pem)
  {
    std::stringstream certstream(cert_pem, std::ios_base::in);
    auto certs = CertificateView::LoadPemFromStream(&certstream);
    if (certs.empty())
    {
      return std::nullopt;
    }

    std::stringstream keystream(key_pem, std::ios_base::in);
    auto key_opt = CertificatePrivateKey::LoadPemFromStream(&keystream);
    if (key_opt == nullptr)
    {
      return std::nullopt;
    }

    quiche::QuicheReferenceCountedPointer<ProofSource::Chain> chain(
        new ProofSource::Chain(certs));

    SniCacheEntry entry;
    entry.chain = chain;
    entry.key = std::make_unique<CertificatePrivateKey>(std::move(*key_opt));
    return entry;
  }

  // ---------------------------------------------------------------------------
  // Http3NodeProofSource
  // ---------------------------------------------------------------------------

  Http3NodeProofSource::Http3NodeProofSource(
      std::unique_ptr<ProofSourceX509> fallback,
      quiche::QuicheReferenceCountedPointer<ProofSource::Chain> default_chain,
      std::unique_ptr<CertificatePrivateKey> default_key,
      Napi::Function sni_callback,
      size_t cache_max)
      : fallback_(std::move(fallback)),
        cache_max_(cache_max)
  {
    if (!sni_callback.IsEmpty() && !sni_callback.IsUndefined() &&
        !sni_callback.IsNull())
    {
      sni_callback_ = Napi::Persistent(sni_callback);
    }

    // Store the default cert+key under "" so handles always have a fallback key.
    SniCacheEntry default_entry;
    default_entry.chain = default_chain;
    default_entry.key = std::move(default_key);
    InsertCache("", std::move(default_entry));
  }

  Http3NodeProofSource::~Http3NodeProofSource() = default;

  const SniCacheEntry *Http3NodeProofSource::LookupCache(
      const std::string &hostname) const
  {
    auto it = cache_map_.find(hostname);
    if (it == cache_map_.end())
    {
      return nullptr;
    }
    return &it->second.second;
  }

  void Http3NodeProofSource::InsertCache(const std::string &hostname,
                                          SniCacheEntry entry)
  {
    auto it = cache_map_.find(hostname);
    if (it != cache_map_.end())
    {
      // Already exists: move to front of LRU and update value.
      lru_list_.splice(lru_list_.begin(), lru_list_, it->second.first);
      it->second.first = lru_list_.begin();
      it->second.second = std::move(entry);
      return;
    }

    // Evict LRU if at capacity (never evict the default "" entry).
    if (cache_map_.size() >= cache_max_)
    {
      for (auto back_it = lru_list_.rbegin(); back_it != lru_list_.rend();
           ++back_it)
      {
        if (!back_it->empty())
        {
          cache_map_.erase(*back_it);
          lru_list_.erase(std::next(back_it).base());
          break;
        }
      }
    }

    lru_list_.push_front(hostname);
    cache_map_.emplace(hostname,
                       std::make_pair(lru_list_.begin(), std::move(entry)));
  }

  void Http3NodeProofSource::ClearSniCache(const std::string &hostname)
  {
    if (hostname.empty())
    {
      // Clear all SNI entries but keep the default "".
      auto it = cache_map_.begin();
      while (it != cache_map_.end())
      {
        if (!it->first.empty())
        {
          lru_list_.erase(it->second.first);
          it = cache_map_.erase(it);
        }
        else
        {
          ++it;
        }
      }
    }
    else
    {
      auto it = cache_map_.find(hostname);
      if (it != cache_map_.end())
      {
        lru_list_.erase(it->second.first);
        cache_map_.erase(it);
      }
    }
  }

  std::unique_ptr<ProofSourceHandle> Http3NodeProofSource::GetHandle()
  {
    return std::make_unique<Http3NodeProofSourceHandle>(this);
  }

  void Http3NodeProofSource::GetProof(
      const QuicSocketAddress &server_address,
      const QuicSocketAddress &client_address,
      const std::string &hostname,
      const std::string &server_config,
      QuicTransportVersion transport_version,
      absl::string_view chlo_hash,
      std::unique_ptr<Callback> callback)
  {
    // GQUIC path: delegate entirely to the fallback.
    fallback_->GetProof(server_address, client_address, hostname, server_config,
                        transport_version, chlo_hash, std::move(callback));
  }

  quiche::QuicheReferenceCountedPointer<ProofSource::Chain>
  Http3NodeProofSource::GetCertChain(
      const QuicSocketAddress &server_address,
      const QuicSocketAddress &client_address,
      const std::string &hostname,
      bool *cert_matched_sni)
  {
    const SniCacheEntry *entry = LookupCache(hostname);
    if (entry != nullptr)
    {
      *cert_matched_sni = true;
      return entry->chain;
    }
    return fallback_->GetCertChain(server_address, client_address, hostname,
                                   cert_matched_sni);
  }

  void Http3NodeProofSource::ComputeTlsExporterHash(
      const std::string &hostname,
      const std::string &server_config_sig,
      std::unique_ptr<Callback> callback)
  {
    fallback_->ComputeTlsExporterHash(hostname, server_config_sig,
                                      std::move(callback));
  }

  TicketCryptographer *Http3NodeProofSource::GetTicketCryptographer()
  {
    return fallback_->GetTicketCryptographer();
  }

  // ---------------------------------------------------------------------------
  // Http3NodeProofSourceHandle
  // ---------------------------------------------------------------------------

  Http3NodeProofSourceHandle::Http3NodeProofSourceHandle(
      Http3NodeProofSource *proof_source)
      : proof_source_(proof_source),
        closed_(false),
        alive_flag_(std::make_shared<bool>(true)),
        selected_key_(nullptr)
  {
  }

  Http3NodeProofSourceHandle::~Http3NodeProofSourceHandle() = default;

  void Http3NodeProofSourceHandle::CloseHandle()
  {
    closed_ = true;
    proof_source_ = nullptr;
    if (alive_flag_)
    {
      *alive_flag_ = false;
    }
  }

  // Public helpers called by async lambdas (which can't access protected callback()).

  void Http3NodeProofSourceHandle::DeliverSelectResult(
      bool ok,
      const quiche::QuicheReferenceCountedPointer<ProofSource::Chain> &chain,
      const CertificatePrivateKey *key,
      bool is_sync)
  {
    selected_key_ = key;
    callback()->OnSelectCertificateDone(ok, is_sync, chain.get(),
                                        /*handshake_hints=*/{},
                                        /*connection_id_data=*/{},
                                        /*is_server_connection_id_replacement=*/false,
                                        /*encoded_transport_params=*/std::nullopt);
  }

  void Http3NodeProofSourceHandle::DeliverSelectFailure(bool is_sync)
  {
    quiche::QuicheReferenceCountedPointer<ProofSource::Chain> null_chain;
    callback()->OnSelectCertificateDone(false, is_sync, nullptr,
                                        {}, {}, false, std::nullopt);
  }

  QuicAsyncStatus Http3NodeProofSourceHandle::SelectCertificate(
      const QuicSocketAddress &server_address,
      const QuicSocketAddress &client_address,
      const QuicConnectionId & /*original_connection_id*/,
      absl::string_view /*ssl_capabilities*/,
      const std::string &hostname,
      absl::string_view /*client_hello_message*/,
      const std::optional<std::string> & /*alps*/,
      const std::vector<uint8_t> & /*quic_transport_params*/,
      const std::optional<std::vector<uint8_t>> & /*early_data_context*/,
      const QuicSSLConfig & /*ssl_config*/)
  {
    if (closed_ || proof_source_ == nullptr)
    {
      DeliverSelectFailure(/*is_sync=*/true);
      return QUIC_SUCCESS;
    }

    // --- Cache hit ---
    const SniCacheEntry *cached = proof_source_->LookupCache(hostname);
    if (cached != nullptr)
    {
      selected_key_ = cached->key.get();
      callback()->OnSelectCertificateDone(true, /*is_sync=*/true,
                                          cached->chain.get(),
                                          {}, {}, false, std::nullopt);
      return QUIC_SUCCESS;
    }

    // --- No SNI callback: use fallback ---
    if (proof_source_->sni_callback_.IsEmpty())
    {
      bool cert_matched_sni = false;
      auto chain = proof_source_->fallback_->GetCertChain(
          server_address, client_address, hostname, &cert_matched_sni);
      const SniCacheEntry *def = proof_source_->LookupCache("");
      selected_key_ = (def != nullptr) ? def->key.get() : nullptr;
      callback()->OnSelectCertificateDone(chain != nullptr, /*is_sync=*/true,
                                          chain.get(),
                                          {}, {}, false, std::nullopt);
      return QUIC_SUCCESS;
    }

    // --- Invoke JS SNI callback ---
    Napi::Env env = proof_source_->sni_callback_.Env();
    Napi::Value result;
    bool threw = false;
    try
    {
      result = proof_source_->sni_callback_.Call(
          {Napi::String::New(env, hostname)});
    }
    catch (const Napi::Error &)
    {
      threw = true;
    }

    if (threw)
    {
      DeliverSelectFailure(/*is_sync=*/true);
      return QUIC_SUCCESS;
    }

    if (result.IsNull() || result.IsUndefined())
    {
      bool cert_matched_sni = false;
      auto chain = proof_source_->fallback_->GetCertChain(
          server_address, client_address, hostname, &cert_matched_sni);
      const SniCacheEntry *def = proof_source_->LookupCache("");
      selected_key_ = (def != nullptr) ? def->key.get() : nullptr;
      callback()->OnSelectCertificateDone(chain != nullptr, /*is_sync=*/true,
                                          chain.get(),
                                          {}, {}, false, std::nullopt);
      return QUIC_SUCCESS;
    }

    // --- Detect Promise (thenable) ---
    if (result.IsObject())
    {
      Napi::Object resultObj = result.As<Napi::Object>();
      Napi::Value thenVal = resultObj.Get("then");

      if (thenVal.IsFunction())
      {
        // Async path.
        // The alive_flag_ shared_ptr is used to detect handle/source teardown.
        auto alive = alive_flag_; // copy shared_ptr into captures
        Http3NodeProofSource *ps = proof_source_;
        Http3NodeProofSourceHandle *handle = this;

        auto onResolve = Napi::Function::New(
            env,
            [alive, ps, handle, hostname, server_address, client_address](
                const Napi::CallbackInfo &info)
            {
              if (!*alive)
                return;

              Napi::Value val = info[0];

              if (val.IsNull() || val.IsUndefined())
              {
                // Fallback cert.
                bool cert_matched_sni = false;
                auto chain = ps->fallback_->GetCertChain(
                    server_address, client_address, hostname, &cert_matched_sni);
                const SniCacheEntry *def = ps->LookupCache("");
                const CertificatePrivateKey *key =
                    (def != nullptr) ? def->key.get() : nullptr;
                handle->DeliverSelectResult(chain != nullptr, chain, key,
                                            /*is_sync=*/false);
                return;
              }

              if (!val.IsObject())
              {
                handle->DeliverSelectFailure(/*is_sync=*/false);
                return;
              }

              Napi::Object obj = val.As<Napi::Object>();

              std::string cert_pem, key_pem;
              Napi::Value certVal = obj.Get("cert");
              Napi::Value keyVal = obj.Get("privKey");

              if (certVal.IsBuffer())
                cert_pem = std::string(
                    certVal.As<Napi::Buffer<char>>().Data(),
                    certVal.As<Napi::Buffer<char>>().ByteLength());
              else
                cert_pem = certVal.ToString().Utf8Value();

              if (keyVal.IsBuffer())
                key_pem = std::string(
                    keyVal.As<Napi::Buffer<char>>().Data(),
                    keyVal.As<Napi::Buffer<char>>().ByteLength());
              else
                key_pem = keyVal.ToString().Utf8Value();

              auto entry_opt =
                  Http3NodeProofSource::ParsePem(cert_pem, key_pem);
              if (!entry_opt.has_value())
              {
                handle->DeliverSelectFailure(/*is_sync=*/false);
                return;
              }

              auto chain = entry_opt->chain;
              ps->InsertCache(hostname, std::move(*entry_opt));
              const CertificatePrivateKey *key =
                  ps->LookupCache(hostname)->key.get();
              handle->DeliverSelectResult(true, chain, key, /*is_sync=*/false);
            });

        auto onReject = Napi::Function::New(
            env,
            [alive, handle](const Napi::CallbackInfo & /*info*/)
            {
              if (!*alive)
                return;
              handle->DeliverSelectFailure(/*is_sync=*/false);
            });

        thenVal.As<Napi::Function>().Call(resultObj, {onResolve, onReject});
        return QUIC_PENDING;
      }
    }

    // --- Synchronous object result ---
    if (!result.IsObject())
    {
      DeliverSelectFailure(/*is_sync=*/true);
      return QUIC_SUCCESS;
    }

    Napi::Object obj = result.As<Napi::Object>();
    std::string cert_pem, key_pem;

    Napi::Value certVal = obj.Get("cert");
    Napi::Value keyVal = obj.Get("privKey");

    if (certVal.IsBuffer())
      cert_pem = std::string(certVal.As<Napi::Buffer<char>>().Data(),
                             certVal.As<Napi::Buffer<char>>().ByteLength());
    else
      cert_pem = certVal.ToString().Utf8Value();

    if (keyVal.IsBuffer())
      key_pem = std::string(keyVal.As<Napi::Buffer<char>>().Data(),
                            keyVal.As<Napi::Buffer<char>>().ByteLength());
    else
      key_pem = keyVal.ToString().Utf8Value();

    auto entry_opt = Http3NodeProofSource::ParsePem(cert_pem, key_pem);
    if (!entry_opt.has_value())
    {
      DeliverSelectFailure(/*is_sync=*/true);
      return QUIC_SUCCESS;
    }

    auto chain = entry_opt->chain;
    proof_source_->InsertCache(hostname, std::move(*entry_opt));
    selected_key_ = proof_source_->LookupCache(hostname)->key.get();
    callback()->OnSelectCertificateDone(true, /*is_sync=*/true, chain.get(),
                                        {}, {}, false, std::nullopt);
    return QUIC_SUCCESS;
  }

  QuicAsyncStatus Http3NodeProofSourceHandle::ComputeSignature(
      const QuicSocketAddress & /*server_address*/,
      const QuicSocketAddress & /*client_address*/,
      const std::string & /*hostname*/,
      uint16_t signature_algorithm,
      absl::string_view in,
      size_t /*max_signature_size*/)
  {
    if (selected_key_ == nullptr)
    {
      callback()->OnComputeSignatureDone(false, true, "", nullptr);
      return QUIC_SUCCESS;
    }

    std::string signature = selected_key_->Sign(in, signature_algorithm);
    bool ok = !signature.empty();
    callback()->OnComputeSignatureDone(ok, true, std::move(signature), nullptr);
    return QUIC_SUCCESS;
  }

} // namespace quic
