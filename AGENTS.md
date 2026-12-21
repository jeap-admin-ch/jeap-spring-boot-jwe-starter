# AGENTS.md

Guidance for coding agents working on this repository. To *use* the starter, read [README.md](README.md) and
[docs/](docs/) instead.

`jeap-spring-boot-jwe-starter` adds JWE end-to-end encryption to jEAP Spring Boot services. It loads RSA key
material from Vault (transit engine) and refreshes it, publishes the public keys as a JWKS endpoint, and decrypts
`application/jose` requests and encrypts responses in a servlet filter (`JweServletFilter`), transparently to the
controllers. The algorithms are `RSA-OAEP-256` for the content-encryption key and `A256GCM` for the payload.
[docs/architecture.md](docs/architecture.md) and [docs/security-considerations.md](docs/security-considerations.md)
explain the design.

## Security constraints (do not violate)

- **No custom cryptography.** Use established JOSE libraries only (Nimbus JOSE+JWT).
- **RSA keys are 4096 bits.** Smaller keys are rejected when loaded (`JweRsaKeys.REQUIRED_KEY_SIZE_BITS`).
- **Key material lives only in the JVM heap.** Never write it to files, logs, environment variables or external
  caches. Log keys only by their public `kid`.
- **Never log plaintext payloads or key material.**
- **A Vault outage must not break decryption** with keys already loaded: serve the cached keys and retry with
  exponential backoff (`JweKeyRefresher`).
- **Fail fast at startup** if Vault is required but the keys cannot be loaded (`JweKeyLoader`).

## Build and test

```bash
./mvnw verify    # full build with all tests; needs Docker (Vault in Testcontainers)
```

- Cover features with Spring Boot integration tests.
- When the Vault integration is under test (key export, refresh, outage), use a real Vault in Testcontainers
  (`AbstractVaultTransitIT`, `JweStarterVaultIT`), not a stub. When it is not, a stub keeps the test focused.
- The static test mode (`jeap.jwe.test.enabled=true`) must keep the encryption testable without Vault.
- Test infrastructure used in more than one module, such as a Vault stub, goes into `jeap-spring-boot-jwe-test`
  (today `JweTestKeys`), included with `<scope>test</scope>`. Do not copy it across modules.

## Module boundaries

- Dependency direction: `crypto` ← `key-management` ← `web` ← `starter`.
- `jeap-spring-boot-jwe-crypto` uses no Spring APIs, only Nimbus (which comes with `spring-security-oauth2-jose`).
- `jeap-spring-boot-jwe-key-management` accesses Vault only through Spring Cloud Vault (`VaultOperations`), never
  through `jeap-vault-starter`.
- **Servlet stack only.** WebFlux is not supported. Web beans are gated on
  `@ConditionalOnWebApplication(type = SERVLET)`, and the encryption is a `jakarta.servlet.Filter`.
- `jeap-spring-boot-jwe-security-it` proves the coexistence with `jeap-spring-boot-security-starter`. It keeps that
  dependency in test scope, so it never reaches the published starter. It has only test sources and attaches an
  empty javadoc jar, which Maven Central requires.
- `jeap-crypto` is the closest reference implementation for Vault key management.

## Configuration

- Properties are under `jeap.jwe` (`JweProperties`). Keep every security-relevant parameter configurable.
- The starter is on by default (`jeap.jwe.enabled`). The Vault beans are additionally gated on
  `spring.cloud.vault.enabled` (matching if missing). The static and the Vault key sources are mutually exclusive.
- The transit path defaults to `transit/<jeap.vault.system-name>`.
- The JWE filter runs at order `0` by default, after the jEAP security starter's authentication at `-100`.

## Code conventions

- Comments explain the what and the why on their own, without a ticket reference.
- Do not create `package-info.java` files.
