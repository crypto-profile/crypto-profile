# `kcmvp` 프로파일 사용 안내

> 이 문서는 영어 원문 [`docs/kcmvp.md`](../kcmvp.md)를 번역한 것입니다. 두 문서의 내용이 다르면 영어 원문이 우선합니다. 이 번역은 아직 한국어 능통자의 검토를 받지 않았습니다.

이 안내서는 빈 프로젝트에서 시작해 `kcmvp` 프로파일로 TLS 1.3 서버와 클라이언트를 만들고 TLS 밖의 기능을 쓰는 데까지를 다룹니다. `kcmvp`에만 해당하는 내용만 다루며, 자세한 내용은 [`usage.md`](../usage.md)와 [`profiles.md`](../profiles.md)(영어)에 있습니다.

## 1. `kcmvp`는 무엇이고, 무엇이 아닌가

**`kcmvp`는 암호알고리즘 집합이며, KCMVP 검증이 아닙니다.** KCMVP 암호모듈 구현안내서(GVI) Part 1(2025년 12월)과 Part 2(2025년 10월)가 검증대상 암호알고리즘으로 정한 것 가운데, 이 크레이트가 구현하지 않은 것을 뺀 집합입니다. 한국의 상대 시스템과 상호운용하는 데 쓰십시오.

**두 AWS-LC FIPS 모듈 어느 쪽에 대해서도 알려진 KCMVP 검증이 없습니다.** 크레이트는 3.x 모듈이나 4.x 모듈이 KCMVP 검증을 받았다는 근거를 찾지 못했으며, 크레이트의 capability 셀은 CMVP 근거만 기록합니다. 그래서 `assert_module_approves`와 `assert_admitted_approved`는 `kcmvp`를 항상 `CryptoError::NoKcmvpValidation`으로 거부합니다(9절).

**이것으로 충분하지 않은 경우.** 상호운용에는 암호알고리즘 집합이 필요하고, 규정 준수에는 크레이트 아래에 KCMVP 검증필 암호모듈이 필요한데, 어떤 프로파일도 검증필 암호모듈을 제공할 수는 없습니다. KCMVP 검증필 암호모듈을 써야 하는 배포 환경은 이 크레이트로 그 의무를 충족할 수 없습니다([결정 0025](../decisions/0025-kcmvp-profile.md)).

**크레이트가 직접 해석한 부분.** GVI의 두 Part 어디에도 TLS에 관한 규정은 없습니다. `kcmvp`가 TLS 1.3만 허용한다는 점, TLS 1.3의 HKDF가 GVI의 키 유도 방식에 부합한다는 점, 하이브리드 안의 ML-KEM-768이 비보안 구성요소에 해당한다는 점은 모두 크레이트의 해석이며, KCMVP의 공식 판단이 아닙니다(10절).

**판(edition).** 2025년 판은 발행 기관이 직접 배포한 파일이 아닌 사본으로 읽었습니다. 발행 기관이 배포한 각 판의 사본과 그 링크 및 SHA-256은 아직 확보하지 못했습니다([sources](../sources.md#south-korea)).

## 2. 백엔드와 링크 방식 선택

백엔드는 정확히 하나만 의존성으로 추가하십시오. `kcmvp`의 목록은 두 백엔드에서 같습니다.

| 백엔드 | 모듈 계열 |
|---|---|
| `crypto-profile-awslc4` | AWS-LC FIPS 4.x |
| `crypto-profile-awslc3` | AWS-LC FIPS 3.x |

```sh
cargo add crypto-profile-awslc4
```

이 프로파일은 0.10.4 다음 릴리스부터 사용할 수 있습니다.

아래 예제처럼 `use crypto_profile_awslc4 as crypto;`라고 써 두면, 모듈 계열을 바꿀 때 `Cargo.toml`의 한 줄과 `use` 한 줄만 고치면 됩니다. Linux x86_64와 aarch64에서는 기본적으로 모듈을 정적으로 링크하며, `AWS_LC_FIPS_SYS_STATIC=0`으로 동적 링크를 선택합니다. macOS에서는 동적 링크만 가능합니다. 링크 방식마다 별개의 모듈이며 각각 자체 CMVP 인증서를 가지고, CMVP 인증서는 KCMVP에 관해 아무것도 말해 주지 않습니다. 자세한 내용: [`usage.md`](../usage.md) 1절과 2절.

## 3. 빌드 사전 요구사항

빌드 과정에서 AWS-LC FIPS 모듈을 소스에서 컴파일하므로, 빌드 호스트에는 C와 C++ 컴파일러, CMake, Go, Perl이 필요하고, 바인딩을 생성하는 플랫폼에서는 clang(libclang)도 필요합니다. Rust 1.99.1 이상도 필요합니다([`usage.md`](../usage.md) 4절).

## 4. `kcmvp` 선택

`resolve`는 TLS 정책과 키 목록을, `admit`은 TLS 밖의 알고리즘 계열을 돌려줍니다. 이름은 정확히 일치해야 합니다. `"kcmvp"`는 파싱되지만 `"KCMVP"`와 `"kcmvp "`는 거부됩니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{Admitted, Options, Profile, Resolved, admit, resolve};

pub fn select(name: &str) -> Result<(Resolved, Admitted), Box<dyn std::error::Error>> {
    let profile: Profile = name.parse()?;
    let options = Options::default();
    Ok((resolve(profile, options)?, admit(profile, options)))
}
```

`Options::default()`로 `resolve(Profile::Kcmvp, ..)`를 호출하면 두 모듈 계열 모두에서 다음을 돌려주며, `excluded`는 비어 있습니다.

| 계열 | 항목(선호 순서) |
|---|---|
| 버전 | TLS 1.3 |
| 암호 스위트 | TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 |
| 키 교환 그룹 | SecP256r1MLKEM768, secp256r1 |
| 서명 방식 | ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256 |
| 자신의 인증서 키 | ECDSA P-256 (`SignatureAlgorithm::EcdsaP256Sha256`) |

## 5. TLS 1.3 서버와 클라이언트

자신의 인증서 키는 프로파일에 따라 생성하고, 인증서 서명 요청은 사용하는 CA에 보냅니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{CryptoError, Resolved, SignatureAlgorithm, csr, tls};

pub fn new_key(r: &Resolved, dns_name: &str) -> Result<(tls::CertificateKey, String), CryptoError> {
    let key = tls::CertificateKey::generate(r, SignatureAlgorithm::EcdsaP256Sha256)?;
    let mut params = csr::CsrParams::default();
    params.dns_names = vec![dns_name.to_string()];
    let request = csr::generate_csr(&key, &params)?;
    Ok((key, request))
}
```

키를 다시 불러오려면 `key.to_pkcs8_der()`의 결과를 보관해 두었다가 `tls::CertificateKey::from_pkcs8_der`로 불러옵니다. CA가 돌려준 인증서 체인으로 만든 서버는 다음과 같습니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ServerConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::rustls::sign::SingleCertAndKey;
use crypto::{CryptoError, Resolved, tls};
use std::sync::Arc;

pub fn server(
    r: &Resolved,
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ServerConfig, CryptoError> {
    let certified = r.certified_key(chain, key)?;
    Ok(tls::server_builder(&r.tls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
```

클라이언트는 신뢰하는 루트 인증서의 PEM 묶음을 받아 다음과 같이 만듭니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ClientConfig;
use crypto::{Resolved, tls};

pub fn client(r: &Resolved, roots_pem: &[u8]) -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let roots = tls::roots_from_pem(roots_pem)?;
    let verifier = tls::server_cert_verifier_builder(roots, &r.tls)?.build()?;
    Ok(tls::client_config(&r.tls, verifier, None)?)
}
```

`read_chain`은 CA가 돌려준 PEM 인증서 체인을 `server`가 받는 형식으로 바꿉니다. 나머지 두 함수는 만들어진 설정을 TCP 연결에서 사용해 각각 한 번씩 메시지를 주고받습니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::pki_types::pem::{self, PemObject};
use crypto::rustls::pki_types::{CertificateDer, ServerName};
use crypto::rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, Stream};
use std::io::{Error, Read, Result, Write};
use std::net::TcpStream;
use std::sync::Arc;

pub fn read_chain(chain_pem: &[u8]) -> std::result::Result<Vec<CertificateDer<'static>>, pem::Error> {
    CertificateDer::pem_slice_iter(chain_pem).collect()
}

pub fn answer(config: Arc<ServerConfig>, mut tcp: TcpStream) -> Result<()> {
    let mut conn = ServerConnection::new(config).map_err(Error::other)?;
    let mut request = [0; 4];
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.read_exact(&mut request)?;
    tls.write_all(b"pong")?;
    conn.send_close_notify();
    conn.complete_io(&mut tcp).map(|_| ())
}

pub fn ask(config: Arc<ClientConfig>, host: &str, mut tcp: TcpStream) -> Result<Vec<u8>> {
    let name = ServerName::try_from(host.to_string()).map_err(Error::other)?;
    let mut conn = ClientConnection::new(config, name).map_err(Error::other)?;
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"ping")?;
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply)?;
    Ok(reply)
}
```

이 설정은 일반적인 rustls 설정이며, 다시 내보낸 `crypto::rustls`를 통해 사용합니다. [`usage.md`](../usage.md) 5절에서 설명하는 경우가 아니면 `rustls`를 직접 의존성으로 선언하지 마십시오. `tokio-rustls`를 쓸 때는 `default-features = false`로 지정하십시오. 기본 기능은 rustls의 기본 제공 provider를 추가합니다. 키 공유(key share) 선택기는 `client_config`가 직접 설정합니다.

- **두 `kcmvp` 상대 사이에서는** TLS 1.3, SecP256r1MLKEM768, TLS_AES_256_GCM_SHA384, ecdsa_secp256r1_sha256 서명으로 핸드셰이크가 이루어집니다.
- **secp256r1만 제시하는 상대**는 secp256r1로 연결됩니다. 제시하는 키 교환 그룹이 모두 P-384, X25519, X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024에 속하는 상대, ChaCha20-Poly1305만 제시하는 상대, TLS 1.2만 지원하는 상대는 연결할 수 없습니다.
- **상대의 RSA-2048 또는 RSA-3072 인증서**는 rsa_pss_rsae_sha256으로 핸드셰이크에 서명할 수 있습니다. 기본값처럼 6절의 옵션이 꺼져 있으면 RSA-4096처럼 기본 검증기가 받아들이는 다른 크기의 RSA 인증서도 연결됩니다. 자신의 인증서 키는 ECDSA P-256만 가능합니다.

## 6. 상대방 인증서

기본값처럼 `Options::peer_certificates_match_profile`이 꺼져 있으면, 상대의 인증서 체인은 기본 체인 알고리즘으로 검사합니다([`usage.md`](../usage.md) 9절). 이 옵션을 켜면 상대의 말단(leaf) 키와, 검증된 경로 위의 모든 서명과 발급자 키에 `kcmvp` 규칙을 적용합니다.

- **키**(말단과 발급자 모두): P-256, 또는 정확히 2048비트나 3072비트이고 공개 지수가 2^16 < e < 2^256인 홀수인 RSA.
- **경로 위의 서명:** SHA-256을 쓰는 ECDSA P-256, 또는 SHA-256을 쓰는 RSA-PSS.

**따라서 이 규칙은 RSA PKCS#1 v1.5로 서명된 체인을 거부하며, 공개적으로 신뢰되는 CA가 발급한 RSA 인증서 체인은 대부분 여기에 해당합니다.** 경로에 P-384, P-521, RSA-4096 키가 있는 경우도 거부합니다. 옵션을 켜기 전에 상대 시스템의 CA가 어떤 알고리즘으로 서명하는지 확인하십시오. 거부될 때는 프로파일과 위반 내용을 담은 `TlsError::PeerCertificate`가 전달됩니다.

규칙이 있는 정책은 strict 빌더를 사용해야 합니다. `tls::client_config`는 그런 정책도 그대로 받습니다. 다음 서버는 클라이언트 인증서를 요구하고 그 인증서에 규칙을 적용합니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ServerConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::rustls::sign::SingleCertAndKey;
use crypto::{Options, Profile, resolve, tls};
use std::sync::Arc;

pub fn mutual_tls_server(
    client_roots_pem: &[u8],
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    let mut options = Options::default();
    options.peer_certificates_match_profile = true;
    let r = resolve(Profile::Kcmvp, options)?;
    let roots = tls::roots_from_pem(client_roots_pem)?;
    let verifier = tls::client_cert_verifier_builder(roots, &r.tls)?.build()?;
    let certified = r.certified_key(chain, key)?;
    Ok(tls::strict_server_builder(&r.tls, verifier)?
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
```

그 클라이언트는 같은 정책에서 만든 자신의 인증서를 `identity`로 넘깁니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::rustls::ClientConfig;
use crypto::rustls::pki_types::CertificateDer;
use crypto::{Options, Profile, resolve, tls};

pub fn mutual_tls_client(
    roots_pem: &[u8],
    chain: Vec<CertificateDer<'static>>,
    key: &tls::CertificateKey,
) -> Result<ClientConfig, Box<dyn std::error::Error>> {
    let mut options = Options::default();
    options.peer_certificates_match_profile = true;
    let r = resolve(Profile::Kcmvp, options)?;
    let roots = tls::roots_from_pem(roots_pem)?;
    let verifier = tls::server_cert_verifier_builder(roots, &r.tls)?.build()?;
    let identity = r.certified_key(chain, key)?;
    Ok(tls::client_config(&r.tls, verifier, Some(identity))?)
}
```

한 `Resolved`에서 만든 키는 다른 `Resolved`의 `certified_key`에서 다시 허용 여부를 검사받으므로, 5절에서 만든 키를 여기서도 쓸 수 있습니다. 규칙 전체와 다른 프로파일의 규칙: [`profiles.md`](../profiles.md#9-impact-of-peer-certificate-enforcement).

## 7. TLS 밖에서

`admit(Profile::Kcmvp, options)`는 다음을 선호 순서대로 허용합니다.

| 계열 | 허용 | 거부되는 예 |
|---|---|---|
| 메시지인증코드(`hmac`) | HMAC-SHA512, HMAC-SHA384, HMAC-SHA256. 키는 해시 출력 길이 이상이어야 하며, 각각 64, 48, 32바이트 | 더 짧은 키, `MacKeyLength` |
| 키 유도(`kdf`) | HKDF와 one-step KDF, 각각 SHA-512, SHA-384, SHA-256 | 빈 `info` 또는 `fixed_info`, `KdfInfoEmpty`. 비어 있지 않으면서 해시 출력보다 짧은 HKDF salt, `KdfSaltLength` |
| 키 설정(`ecdh`) | P-256 ECDH, DHKEM(P-256, HKDF-SHA256) | P-384, P-521, X25519 |
| 인증암호화(`aead`) | AES-256-GCM, AES-128-GCM | ChaCha20-Poly1305 |
| 해시함수(`digest`) | SHA-512, SHA-384, SHA-256, SHA3-512, SHA3-384, SHA3-256 | |
| 전자서명(`signature`) | SHA-256을 쓰는 ECDSA P-256, DER 또는 고정 길이 형식(ES256) | RSA, Ed25519, ML-DSA |
| 키 캡슐화(`kem`) | 없음 | 모든 ML-KEM 파라미터 집합 |
| 키 전송(`key_transport`) | SHA-256을 쓰는 RSA-OAEP 3072, 그다음 2048 | RSA-4096, SHA-1, SHA-384, SHA-512 |

거부된 알고리즘은 `CryptoError::NotInProfile`입니다. HKDF salt가 `None`이거나 비어 있으면 RFC 5869의 기본값인, 해시 출력 길이(HashLen)만큼 0x00으로 채운 바이트열이 되며, 아래 예제가 이 방식을 씁니다. 또한 GVI는 이러한 키 유도에 쓰는 키를 암호모듈이 직접 설정하거나 난수발생기로 생성하도록 요구하는데, HKDF에서는 salt가 그 키입니다(Part 1 D.2, 85쪽). 크레이트는 호출자가 넘긴 salt의 출처를 확인할 수 없으며, 0x00 바이트열은 암호모듈이 아니라 크레이트가 설정합니다. HMAC 키는 난수발생기와 같이 GVI가 정한 중요보안매개변수(SSP) 생성 방법으로 만들어야 하며(Part 2, 56쪽), 이를 충족하는 것은 호출자의 책임입니다. 두 가지 sealed box는 모두 허용되지 않습니다. `sealbox`에는 P-384 ECDH가, `sealbox::mlkem`에는 ML-KEM-1024가 필요하기 때문입니다.

다음은 송신자가 수신자의 P-256 공개키로 ECDH 키 설정을 수행하고, HKDF-SHA256으로 AES-256-GCM 키를 유도해 메시지를 암호화하는 예입니다.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{AeadAlgorithm, CryptoError, KdfAlgorithm, KeyAgreementAlgorithm, Options, Profile};
use crypto::{admit, aead, ecdh, kdf};

pub struct Sealed {
    pub ephemeral_public: Vec<u8>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub fn seal_to(recipient_public: &[u8], aad: &[u8], message: &[u8]) -> Result<Sealed, CryptoError> {
    let a = admit(Profile::Kcmvp, Options::default());
    let ephemeral = ecdh::EphemeralKey::generate(&a, KeyAgreementAlgorithm::EcdhP256)?;
    let ephemeral_public = ephemeral.public_key().to_vec();
    let mut info = b"example-app v1 message key".to_vec();
    info.extend_from_slice(&ephemeral_public);
    info.extend_from_slice(recipient_public);
    let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha256, salt: None, info: &info };
    let derived = ephemeral.agree(recipient_public, &spec, 32)?;
    let key = aead::Key::new(&a, AeadAlgorithm::Aes256Gcm, derived.as_bytes())?;
    let mut ciphertext = message.to_vec();
    let (nonce, tag) = key.seal_in_place(aad, &mut ciphertext)?;
    ciphertext.extend_from_slice(&tag);
    Ok(Sealed { ephemeral_public, nonce, ciphertext })
}
```

수신자는 `ecdh::StaticKey::from_pkcs8_der`로 불러온 정적 P-256 키를 가지고, 같은 `info`로 같은 키를 유도합니다. 이 키는 크레이트 밖에서 만들어야 합니다(예: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER`). 송신자에게는 `StaticKey::public_key()`가 돌려주는 65바이트 비압축 점을 전달하십시오.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{AeadAlgorithm, CryptoError, KdfAlgorithm, KeyAgreementAlgorithm, Options, Profile};
use crypto::{admit, aead, ecdh, kdf};

pub fn open_from(
    recipient_pkcs8: &[u8],
    ephemeral_public: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let a = admit(Profile::Kcmvp, Options::default());
    let recipient =
        ecdh::StaticKey::from_pkcs8_der(&a, KeyAgreementAlgorithm::EcdhP256, recipient_pkcs8)?;
    let mut info = b"example-app v1 message key".to_vec();
    info.extend_from_slice(ephemeral_public);
    info.extend_from_slice(recipient.public_key());
    let spec = kdf::Spec::Hkdf { algorithm: KdfAlgorithm::HkdfSha256, salt: None, info: &info };
    let derived = recipient.agree(ephemeral_public, &spec, 32)?;
    let key = aead::Key::new(&a, AeadAlgorithm::Aes256Gcm, derived.as_bytes())?;
    let mut buf = ciphertext.to_vec();
    Ok(key.open_in_place(nonce, aad, &mut buf)?.to_vec())
}
```

암호화(seal) 시 nonce는 모듈 내부에서 생성되며, 직접 고른 nonce로 암호화하는 방법은 없습니다. 수신자의 공개키는 암호화하기 전에 인증하십시오. `ecdh`는 이를 하지 않습니다. 계열별 자세한 내용: [`usage.md`](../usage.md) 13절부터 21절, [`profiles.md`](../profiles.md) 10절부터 17절.

## 8. 옵션

- **`pq_key_exchange_required`**는 그룹을 SecP256r1MLKEM768 하나만 남기므로, secp256r1만 제시하는 상대는 연결할 수 없습니다. 그 밖에는 바뀌지 않습니다.
- **`peer_certificates_match_profile`**은 6절의 규칙을 켭니다.
- **`refuse_256_bit_curves`**는 유일한 키인 ECDSA P-256을 제거하므로, `resolve`는 키 알고리즘 계열에 대해 `CryptoError::EmptyProfile`로 `kcmvp`를 거부하고, TLS 밖에서는 `kcmvp`에 키 설정도 전자서명도 남지 않습니다. 이 옵션을 `kcmvp`와 함께 쓰지 마십시오.
- **`cnsa1_unclassified_nss`**는 아무 영향이 없습니다.

## 9. 모듈 승인, 그리고 FIPS 호출이 말해 주는 것

`assert_module_approves(&r)`와 `assert_admitted_approved(&a, families)`는 첫 번째 검사로 `kcmvp`를 `CryptoError::NoKcmvpValidation`("no KCMVP validation is known for the running module")으로 거부합니다. 이 거부는 FIPS 모드 검사보다 먼저 이루어지고, 양자내성 옵션의 설정과 관계없으며, 빈 목록을 포함한 어떤 계열 목록에도 적용됩니다. `requires_kcmvp_validation(profile)`은 `kcmvp`에 대해서만 참입니다.

검증 의무가 있는 배포 환경은 이 거부에서 멈춰야 합니다. 검증 의무가 없는 환경은 이 거부를 기록하고 계속 진행할 수 있지만, 그 밖의 거부는 모두 그대로 반환해야 합니다. `kcmvp`에서는 이 거부가 가장 먼저 반환되어 `NotFips`를 포함한 다른 거부가 드러나지 않으므로, `fips::assert_fips_module()`도 함께 호출하십시오.

```rust
use crypto_profile_awslc4 as crypto;
use crypto::{Admitted, CryptoError, Family, Resolved};
use crypto::{assert_admitted_approved, assert_module_approves};

pub fn report_approval(r: &Resolved, a: &Admitted, families: &[Family]) -> Result<(), CryptoError> {
    for result in [assert_module_approves(r), assert_admitted_approved(a, families)] {
        match result {
            Err(e @ (CryptoError::NoKcmvpValidation | CryptoError::NotApproved { .. })) => {
                eprintln!("{} ({}): {e}", r.profile, r.options);
            }
            other => other?,
        }
    }
    Ok(())
}
```

이때도 프로파일의 암호알고리즘 집합은 모든 핸드셰이크와 모든 호출에 그대로 적용되지만(상대방 인증서에는 6절의 옵션을 켠 경우에만 적용됩니다), 모듈이 그 집합에 대해 승인되었음을 보여 주는 것은 아무것도 없습니다.

**FIPS 호출은 CMVP에 관한 질문에만 답합니다.** `fips::approval`, `fips::certificate`, `fips::assert_fips_client_config`, `fips::assert_fips_server_config`는 프로파일을 받지 않으며, `tls::Policy`에도 프로파일 정보가 없습니다. `kcmvp`로 만든 설정은 FIPS 모드에서 `assert_fips_client_config`와 `assert_fips_server_config`를 통과하지만, 이는 KCMVP에 관해 아무것도 말해 주지 않습니다. 그래도 시작할 때 `fips::assert_fips_module()`은 호출하십시오. FIPS 모드가 아닌 모듈을 거부하는 것이 이 호출입니다([`usage.md`](../usage.md#8-two-different-fips-questions)).

## 10. 잔여 사항

다음 항목은 [`profiles.md`](../profiles.md#4-named-residuals) 4절의 42번부터 47번 항목에 있습니다.

- **두 모듈 어느 쪽에 대해서도 알려진 KCMVP 검증이 없습니다**(42번 항목).
- **TLS 1.3만 허용하는 것은 크레이트의 해석입니다.** TLS 1.3의 HKDF-Extract는 GVI의 키 유도 방식(Part 1 D.2, 85쪽)과 마찬가지로 (EC)DHE 공유 비밀을 HMAC의 메시지로 받으며, SecP256r1MLKEM768은 Part 1 C.5의 예시처럼 ECDH 비밀을 앞에 둡니다. TLS 1.2의 PRF는 premaster secret을 HMAC의 키로 받습니다. GVI는 키 유도를 목적으로 하는 핵심보안매개변수(CSP)인 경우에만 이를 허용하는데, 크레이트는 premaster secret이 이에 해당한다고 주장하지 않습니다. 따라서 규정 문서나 시험기관이 달리 밝히기 전까지 TLS 1.2는 제외합니다. 이는 KCMVP의 공식 판단이 아닙니다(43번 항목).
- **ML-KEM-768에 대해서는 어떤 보안성도 주장하지 않습니다.** Part 1 C.5(79-81쪽)는 하이브리드의 양자내성 암호 부분을 비보안 구성요소로 다루며, 특정 알고리즘을 지정하지 않습니다. 이것이 ML-KEM-768을 포함한다는 것은 크레이트의 해석입니다. SecP256r1MLKEM768에서 보안성의 근거는 ECDH P-256입니다(44번 항목).
- **GCM IV.** Part 1 C.1(74-75쪽)은 GCM IV의 생성 및 복구 방법과, 키 하나당 2^32회의 호출 한도를 정합니다. C.1은 또한 암호화를 2^32 − 1회 수행한 뒤에는 키를 변경하도록 요구합니다. `AeadLimit`은 그보다 한 번 늦게 동작하므로, C.1을 따르려면 2^32 − 1회 암호화한 뒤 직접 키를 교체해야 합니다. 45번 항목은 크레이트의 구성을 이에 비추어 설명하며, C.1에 부합한다고 주장하지 않습니다. TLS 밖에서는 모듈이 암호화할 때마다 내부에서 96비트 nonce를 생성하고, 하나의 `aead::Key` 객체는 2^32 + 1번째 암호화를 `CryptoError::AeadLimit`으로 거부합니다. 같은 키 바이트로 객체를 두 개 만들면 한도는 객체마다 따로 적용되어 각각 2^32회까지 암호화할 수 있습니다. 난수는 모듈의 난수발생기(DRBG)에서 나오며, 이 난수발생기에 대해 크레이트가 알고 있는 KCMVP 검증은 없습니다. TLS 1.3 레코드에서 nonce는 연결의 IV와 레코드 순서 번호를 XOR한 값입니다. QUIC 패킷은 호출자가 만든 nonce로, 모듈의 TLS 1.3 IV 단위 밖에서 암호화됩니다. 태그는 128비트입니다.
- **P-256의 ECDH 여인자(cofactor)**는 1이므로, Part 2의 여인자 곱셈 옵션은 결과를 바꾸지 않습니다(46번 항목).

## 11. 아직 제공하지 않는 한국 암호알고리즘

ARIA, SEED, LEA, HIGHT, LSH, KCDSA, EC-KCDSA는 KCMVP 검증대상 암호알고리즘 목록에 있지만, AWS-LC는 이 중 어느 것도 구현하지 않으므로 `kcmvp`는 이 알고리즘만 제시하는 상대와 상호운용할 수 없습니다([`profiles.md`](../profiles.md#4-named-residuals) 4절, 47번 항목). 한국 암호알고리즘을 갖춘, KCMVP 검증필 암호모듈 기반의 백엔드에는 별도의 결정이 필요합니다([결정 0025](../decisions/0025-kcmvp-profile.md)).
