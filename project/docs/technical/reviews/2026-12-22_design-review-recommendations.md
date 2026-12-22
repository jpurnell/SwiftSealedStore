Here are recommendations for both the **Owner** and **Reviewer** questions based on the design specification and code appendix.

### Recommendations for the Owner Questions

* **SHA-384 for HKDF and Key ID**: **Adopt SHA-384 immediately.**  
* **Why**: The portfolio rules explicitly mandate **SHA-384/512 for new formats** wherever both ends are controlled 1, 2\. Since no code or format is currently deployed, switching now only requires updating two function calls 3 and avoids a breaking format change post-deployment 3, 4\.  
* **Action**: Update HMAC and HKDF to use SHA384 3\. Use **Project Wycheproof** test vectors to supplement RFC 5869 4\.  
* **Rollback Protections**: **Document the limitation and let consumers handle state counters.**  
* **Why**: The proposed format contains no version sequence or counter, leaving files like the swift-oauth credential store susceptible to rollback attacks if an attacker can overwrite disk files 4, 5\.  
* **Action**: State in the package documentation that container-level rollback defense is out of scope 4\. For consumers where restoring older state poses security risks (e.g., revoked OAuth credentials), require them to encode a **monotonic generation counter or timestamp** inside the SealingContext subject string 4\.  
* **Outside Cryptographic Reviewer**: **Identify and schedule the reviewer before tagging 0.1.0.**  
* **Why**: Version 1.0.0 is explicitly gated on an outside cryptographic audit 6, 7\. Without securing a reviewer and timeframe early, the 1.0.0 release date remains unanchored 7\.  
* **16 MiB Cap & Streaming**: **Audit planned consumers before locking down the file API.**  
* **Why**: SealedFile.read defaults to a 16 MiB limit 8\. If the financial vault or future services require storing larger blobs, loading the entire payload into memory will cause performance degradation or out-of-memory errors 7, 8\.  
* **Action**: If vault payloads exceed 16 MiB or demand chunked processing, introduce a streaming reader/writer API prior to locking version 1.0.0 7-9.  
* **Vault Package Inclusion**: **Formally confirm vault requirements for 0.1.0.**  
* **Why**: If the vault is an intended consumer, its needs (handling large files, anti-rollback, or managing many values under one key) must inform the initial 0.1.0 design rather than forcing breaking changes after 1.0.0 7\.  
* **tvOS and watchOS Platform Targets**: **Drop tvOS and watchOS from initial scope unless actively required.**  
* **Why**: Supporting tvOS and watchOS adds CI build times and simulator execution costs to every release 7\. None of the four initial consumers (swift-oauth, SwiftMCPClient, SwiftPushInbox, SwiftIdentity) require tvOS or watchOS 10, 11\.  
* **Retired Key Removal Dates**: **Add optional deprecation/expiration metadata to retired keys.**  
* **Why**: A key ring that indefinitely retains compromised retired keys leaves a perpetual window for decrypted legacy blobs if a retired key is leaked 4, 5\. Adding removal dates or lifecycle policies prevents endless trust of compromised keys 4, 5, 12\.

### Recommendations for the Reviewer Questions

* **Unambiguous HKDF Info String**: **Yes, the construction is unambiguous.**  
* **Why**: The info string concatenates a fixed ASCII label, a fixed 22-byte header slice, and a self-delimiting encodedContext with explicit length prefixes on all dynamic fields 13, 14\. This structure prevents framing collisions between different context values 13-15.  
* **16-Byte Truncated HMAC as Key ID**: **Yes, 16 bytes (128 bits) is sufficient.**  
* **Why**: 128 bits under HMAC provides a 2^64 birthday bound against collisions, which is more than adequate for key identification on a single key ring 14, 16\. Enforcing uniqueness at SealingKeyRing construction adds an extra safety layer 6, 12\.  
* **Double Context Binding (HKDF Info \+ AAD)**: **Remove context from AAD and bind it solely in HKDF.**  
* **Why**: Binding the context into HKDF derives a key that can only decrypt blobs matching that exact context 4, 6, 14\. Authenticating context again in the AES-GCM AAD adds duplicate layout logic for secondary implementations to match without providing additional cryptographic protection 4, 14, 17, 18\.  
* **Key Commitment**: **Key commitment is not strictly necessary for single-user scenarios.**  
* **Why**: Because every key belongs to a single user and the 16-byte key ID explicitly selects the key before derivation, multi-key decryption attacks on un-committed AES-GCM ciphertexts are mitigated 4, 5, 14, 18\. However, if multi-tenant key rings are introduced in the future, key commitment (e.g., deriving 64 bytes and storing a commitment tag) should be re-evaluated 4, 5\.  
* **Unknown Key ID vs. Authentication Failure**: **Keep unknown key ID as a distinct error.**  
* **Why**: The key ID is stored unencrypted in bytes 6–21 of the header and is visible to anyone with file access 5, 15, 19\. Differentiating an missing key from a cryptographic MAC failure aids developer debugging without introducing a secret-leaking side-channel 15, 18\.  
* **Random Nonce vs. Fixed Nonce**: **Retain the random nonce.**  
* **Why**: Even though HKDF derives a unique key per seal, retaining a 12-byte random nonce ensures compatibility with standard AES.GCM.open primitives across platforms without requiring custom zero-nonce wrappers 4, 17, 18\. The 12-byte overhead is minor relative to the overall 66-byte header 19, 20\.  
* **SEAL-Prefixed Blob Migration Safety**: **Safe, provided legacy: is strictly opt-in.**  
* **Why**: The probability of a legacy blob starting with "SEAL" magic bytes is 2^-32 21\. If a collision occurs, format 1 verification will fail (e.g. tag or algorithm check) and fall back safely to legacy decryption if the caller enabled legacy mode 3, 8, 18, 21\.  
* **Standard Construction Adoption (Tink / age)**: **Evaluate adopting or aligning with age or Tink's AES-GCM-HKDF.**  
* **Why**: Designing a custom 66-byte header and derivation composition creates custom cryptanalysis overhead 4, 22\. Standard constructions like age (per-file key derivation) or Google Tink (AES-GCM-HKDF streaming) are heavily reviewed and solve key derivation, streaming, and context binding cleanly 9\.

🔍 I can draft a detailed technical matrix comparing the custom SwiftSealedStore header layout with age and Tink formats if you'd like to evaluate standard adoption.  
