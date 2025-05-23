
connect에서 ws_stream을 반환 하는 내부 로직 중 connect_async를 호출하는 부분에 아래 구현 된 메서드를 호출 하면
인증서를 무시하거나 Root CA를 추가 할 수 있다.

인증서 무시
```rust
#[cfg(feature = "signal-client-tokio")]
async fn connect_ws_stream_with_insecure_tls(url: url::Url) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, WsError> {
    if url.scheme() == "wss" {
        #[cfg(feature = "rustls-tls-native-roots")]
        {
            use std::sync::Arc;
            use tokio_rustls::{rustls, TlsConnector};
            struct NoCertificateVerification;
            impl rustls::client::ServerCertVerifier for NoCertificateVerification {
                fn verify_server_cert(
                    &self,
                    _end_entity: &rustls::Certificate,
                    _intermediates: &[rustls::Certificate],
                    _server_name: &rustls::ServerName,
                    _scts: &mut dyn Iterator<Item = &[u8]>,
                    _ocsp_response: &[u8],
                    _now: std::time::SystemTime,
                ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
                    Ok(rustls::client::ServerCertVerified::assertion())
                }
            }
            let host = url.host_str().ok_or_else(|| {
                WsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Target URL has no host",
                ))
            })?;
            let mut root_store = rustls::RootCertStore::empty();
            match rustls_native_certs::load_native_certs() {
                Ok(certs) => {
                    let roots: Vec<rustls::Certificate> = certs
                        .into_iter()
                        .map(|cert| rustls::Certificate(cert.0))
                        .collect();
                    for root in roots {
                        root_store.add(&root).map_err(|e| {
                            WsError::Io(io::Error::new(
                                io::ErrorKind::Other,
                                format!("Failed to parse root certificate: {:?}", e),
                            ))
                        })?;
                    }
                }
                Err(e) => {
                    return Err(WsError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Could not load native root certificates: {}", e),
                    )));
                }
            }
            let mut tls_config = rustls::ClientConfig::builder()
                .with_safe_defaults()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            tls_config
                .dangerous()
                .set_certificate_verifier(Arc::new(NoCertificateVerification));
            let server_name = rustls::ServerName::try_from(host).map_err(|_| {
                WsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Invalid DNS name: {}", host),
                ))
            })?;
            let tcp_stream = TokioTcpStream::connect(format!("{}:{}", host, url.port_or_known_default().unwrap_or(443))).await.map_err(WsError::Io)?;
            let connector = TlsConnector::from(Arc::new(tls_config));
            let tls_stream = connector
                .connect(server_name, tcp_stream)
                .await
                .map_err(|e| {
                    WsError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("TLS connection error: {}", e),
                    ))
                })?;
            let stream = MaybeTlsStream::Rustls(tls_stream);
            let (ws_stream, _) = tokio_tungstenite::client_async_with_config(url, stream, None).await?;
            Ok(ws_stream)
        }
        #[cfg(not(feature = "rustls-tls-native-roots"))]
        {
            return Err(WsError::Io(io::Error::new(
                io::ErrorKind::Other,
                "WSS direct connection requires rustls-tls-native-roots feature",
            )));
        }
    } else {
        let (ws_stream, _) = connect_async(url).await?;
        Ok(ws_stream)
    }
}
```

RootCA 추가
```rust
#[cfg(feature = "signal-client-tokio")]
async fn connect_ws_stream_with_custom_root( url: url::Url ) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, WsError> {
    if url.scheme() == "wss" {
        #[cfg(feature = "rustls-tls-native-roots")]
        {
            use std::sync::Arc;
            use tokio_rustls::{rustls, TlsConnector};
            let host = url.host_str().ok_or_else(|| {
                WsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Target URL has no host",
                ))
            })?;
            let mut root_store = rustls::RootCertStore::empty();
            // Load system roots
            match rustls_native_certs::load_native_certs() {
                Ok(certs) => {
                    let roots: Vec<rustls::Certificate> = certs
                        .into_iter()
                        .map(|cert| rustls::Certificate(cert.0))
                        .collect();
                    for root in roots {
                        root_store.add(&root).map_err(|e| {
                            WsError::Io(io::Error::new(
                                io::ErrorKind::Other,
                                format!("Failed to parse root certificate: {:?}", e),
                            ))
                        })?;
                    }
                }
                Err(e) => {
                    return Err(WsError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Could not load native root certificates: {}", e),
                    )));
                }
            }
            // Add custom cert(s) - 하드코딩된 인증서 사용
            let custom_cert_pem = r#"-----BEGIN CERTIFICATE-----
MIIFZTCCA02gAwIBAgIUaSlceVPrLNjG+aB7y3KzIakqIMswDQYJKoZIhvcNAQEL
BQAwQjELMAkGA1UEBhMCS1IxDjAMBgNVBAgMBVNlb3VsMRAwDgYDVQQKDAdWSVJO
RUNUMREwDwYDVQQDDAhNeVJvb3RDQTAeFw0yNTA1MjIwMzAzMDJaFw0zNTA1MjAw
MzAzMDJaMEIxCzAJBgNVBAYTAktSMQ4wDAYDVQQIDAVTZW91bDEQMA4GA1UECgwH
VklSTkVDVDERMA8GA1UEAwwITXlSb290Q0EwggIiMA0GCSqGSIb3DQEBAQUAA4IC
DwAwggIKAoICAQCa39VbSYoulBP0huSSHKoKOsxQHOx9ws4gi4UI+kAJJ7UOXabv
S3i5tvQkdo2JOr0w/0FE/XbNYuyOtjf6alI08M45OIYlYESQpbQw8OtLbS3By7aM
YJmTIiUYR/dhb7LrP2Y5HjS8wWw/LVdqzTBaI3++AyktabGQGCj1v5M/Zy+XiBU/
IgXgHHskJUSk3fV8PvLoXeSyoGczkkavmTeiSTRTxTWEPM36IGqdM/pGwANhmEfq
yKoYbIZhTgCJmFsSVWfBxpGaK9OCDN7zVhmZKPsnor3Gr7w31QzHhO9lMX1eefbL
735EGFZPPkIdZ4BdAp7zEhX0vWaS6f98VLmHUzLdGS0FmGEJRNtSY8+ZZsZwl9ZI
KPHy3M8eYWghwxWm8NRGiOQX/1hoJokqUiMcRA8IOQ5ZRwHysyI+ASZ6KvfYGjpK
HxroKgHszSOZA+EIqyUtpHhMgsTvlOtpitInkzQ7WjIXnzqqh0+AmTBz9fGQlNzS
+eEVUWwgDg1HmByvi7Mp2VFZHGSq1+CRftffQRqlNX4r70rkXO35KEbZ5NHvCUTX
QINood90AK3KT/Xe3PkTPB4a47lHSA6KNCc3dVCP5KmQmOS+1Oku2qPGMj79Lr0x
m0ne4FSk/HAOwDr/IA7t2mTJIr0IfOvurwQN8EvuJRDNf/Tb5o8l28knwwIDAQAB
o1MwUTAdBgNVHQ4EFgQUfme/s9iYcGzE+CCuBogXysUg4wwwHwYDVR0jBBgwFoAU
fme/s9iYcGzE+CCuBogXysUg4wwwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B
AQsFAAOCAgEAS7HZW0j2Fquwf+Fg81WBNsCNuL3K1vfhoQZScl+/VupkQCKxF4p0
Z9ttxQj0zPQQAC5U8mSbynk7gSGEJ2JlvKKcOCTnZLNlnMmTWPmvtRap821Ogg3z
93p/+StdRWbEplLK8N1KefE+kWAaHjSe4WiBeuvdLntDiuHXF7ap+U6j6PIoNQ6A
Qu8RMsnPgOnsUZQlmi/bo2rtm3M2MT6c/HGtkcBVrl/dlh34AFwIeAN17V+fzJHV
Iflm5uyYvPUiMVfEnysD9b6+jektvKb4FGX+Sv+NEab3nElNzbG90Ur36GWGBAUn
cJqLX9aS/9bwSYIreIv9NiBtgXx6jTlefsPMO4MXXcrqZPKo9rkDQ9wf1OFfk9+r
KFugtz03+/KnhTpEzQGp8tqhxciAZn7F1xaYHEf5IA2thrqtRVZ81LWqq7iPnAtq
RLW2lGHuMOWUCda2ZizPNo9RvD6pl+haeI9DwxxGsl6zXHRsEMBiuK5jsa0iZ4Iu
Lk/KK3r2NR+Gj1gSmH9oiL/gywVtrE67uHFiLMubs2EywcgjrpK/gLHnO/LOyAAW
kEMdRh8IAqEncZb5LwztoJLseVRLpbqpCoup8c6t3qEF09R0bUH5WRAfJizeLkyR
gAxN2l3EiBew4eD+pRkURa7BO7nCprS9Biasa8eRw8LndRPJeHmmFnw=
-----END CERTIFICATE-----"#;
            let mut pem = custom_cert_pem.as_bytes();
            let custom_certs = rustls_pemfile::certs(&mut pem)
                .map_err(|e| WsError::Io(io::Error::new(io::ErrorKind::Other, format!("Failed to parse custom cert: {:?}", e))))?;
            for cert in custom_certs {
                root_store.add(&rustls::Certificate(cert)).map_err(|e| {
                    WsError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Failed to add custom root certificate: {:?}", e),
                    ))
                })?;
            }
            let mut tls_config = rustls::ClientConfig::builder()
                .with_safe_defaults()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let server_name = rustls::ServerName::try_from(host).map_err(|_| {
                WsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Invalid DNS name: {}", host),
                ))
            })?;
            let tcp_stream = TokioTcpStream::connect(format!("{}:{}", host, url.port_or_known_default().unwrap_or(443))).await.map_err(WsError::Io)?;
            let connector = TlsConnector::from(Arc::new(tls_config));
            let tls_stream = connector
                .connect(server_name, tcp_stream)
                .await
                .map_err(|e| {
                    WsError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("TLS connection error: {}", e),
                    ))
                })?;
            let stream = MaybeTlsStream::Rustls(tls_stream);
            let (ws_stream, _) = tokio_tungstenite::client_async_with_config(url, stream, None).await?;
            Ok(ws_stream)
        }
        #[cfg(not(feature = "rustls-tls-native-roots"))]
        {
            return Err(WsError::Io(io::Error::new(
                io::ErrorKind::Other,
                "WSS direct connection requires rustls-tls-native-roots feature",
            )));
        }
    } else {
        let (ws_stream, _) = connect_async(url).await?;
        Ok(ws_stream)
    }
}
```

인증부분을 수정 하고 commit 후, 적절한 Tag를 단다. rust-sdks/livekit-ffi@0.12.20 형태인데, 이미 태그가 있을 것이므로 뒤에 v나 원하는 글자를 붙인다.
![image](https://github.com/user-attachments/assets/2891aeee-d968-4faa-8cac-3929a1fc0671)
Action이 자동으로 수행 되고 Release에 해당 버전의 빌드 파일이 올라간다.


Action을 실행해서 빌드하려면 Github에서 Action => FFI => Run workflow를 누르고 원하는 브랜치를 선택 후 Run workflow 녹색 버튼을 누른다.
![image](https://github.com/user-attachments/assets/32ca4a1e-513b-4949-b31a-0a38e85fd2a7)

Draft Release가 되도록 다시 적절한 태그를 달고 커밋 한다.


Release에 Draft를 publish 한다.
