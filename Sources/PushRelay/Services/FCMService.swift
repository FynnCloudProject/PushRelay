import AsyncHTTPClient
import Crypto
import _CryptoExtras
import Foundation
import NIOCore
import Vapor

public struct FCMHTTPResponse: Sendable, Equatable {
    public let status: HTTPResponseStatus
    public let body: Data

    public init(status: HTTPResponseStatus, body: Data) {
        self.status = status
        self.body = body
    }
}

public protocol FCMTransport: Sendable {
    func post(
        url: String,
        headers: [(String, String)],
        body: Data,
        timeoutSeconds: Int64
    ) async throws -> FCMHTTPResponse
}

public struct HTTPClientFCMTransport: FCMTransport, Sendable {
    private let client: HTTPClient

    public init(client: HTTPClient) {
        self.client = client
    }

    public func post(
        url: String,
        headers: [(String, String)],
        body: Data,
        timeoutSeconds: Int64
    ) async throws -> FCMHTTPResponse {
        var req = HTTPClientRequest(url: url)
        req.method = .POST
        for (name, value) in headers {
            req.headers.replaceOrAdd(name: name, value: value)
        }
        req.body = .bytes(ByteBuffer(data: body))
        let res = try await client.execute(req, timeout: .seconds(timeoutSeconds))
        let collected = try await res.body.collect(upTo: 256 * 1024)
        return FCMHTTPResponse(
            status: HTTPResponseStatus(statusCode: Int(res.status.code)),
            body: Data(collected.readableBytesView)
        )
    }
}

public actor FCMTokenProvider {
    private static let fcmScope = "https://www.googleapis.com/auth/firebase.messaging"
    private static let refreshBufferSeconds: TimeInterval = 120
    private static let jwtLifetimeSeconds: TimeInterval = 3_600

    private let config: FCMConfig
    private let transport: any FCMTransport
    private let now: @Sendable () -> Date

    private var cachedToken: String?
    private var expiresAt: Date = .distantPast

    private struct TokenResponse: Decodable {
        let access_token: String?
        let expires_in: Int?
        let error: String?
        let error_description: String?
    }

    private struct JWTHeader: Encodable {
        let alg: String
        let typ: String
        let kid: String?
    }

    private struct JWTClaims: Encodable {
        let iss: String
        let scope: String
        let aud: String
        let iat: Int
        let exp: Int
    }

    public enum TokenError: Error, Sendable {
        case signingFailed(String)
        case exchangeFailed(String)
    }

    public init(
        config: FCMConfig,
        transport: any FCMTransport,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.config = config
        self.transport = transport
        self.now = now
    }

    public func accessToken(forceRefresh: Bool = false) async throws -> String {
        let current = now()
        if !forceRefresh, let token = cachedToken, current < expiresAt.addingTimeInterval(-Self.refreshBufferSeconds) {
            return token
        }

        let assertion = try Self.makeSignedJWT(config: config, now: current)
        let form = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=\(assertion)"
        let response = try await transport.post(
            url: config.tokenURI,
            headers: [
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Accept", "application/json"),
            ],
            body: Data(form.utf8),
            timeoutSeconds: 10
        )

        let decoded = try? JSONDecoder().decode(TokenResponse.self, from: response.body)
        guard (200 ..< 300).contains(response.status.code),
              let token = decoded?.access_token,
              !token.isEmpty
        else {
            let reason = decoded?.error ?? "oauth_http_\(response.status.code)"
            throw TokenError.exchangeFailed(reason)
        }

        let ttl = TimeInterval(max(300, min(decoded?.expires_in ?? 3_600, 3_600)))
        cachedToken = token
        expiresAt = current.addingTimeInterval(ttl)
        return token
    }

    public func invalidate() {
        cachedToken = nil
        expiresAt = .distantPast
    }

    static func makeSignedJWT(config: FCMConfig, now: Date) throws -> String {
        let iat = Int(now.timeIntervalSince1970)
        let exp = iat + Int(jwtLifetimeSeconds)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        let headerData = try encoder.encode(JWTHeader(alg: "RS256", typ: "JWT", kid: config.privateKeyID))
        let claimsData = try encoder.encode(JWTClaims(
            iss: config.clientEmail,
            scope: fcmScope,
            aud: config.tokenURI,
            iat: iat,
            exp: exp
        ))

        let signingInput = "\(base64URLEncode(headerData)).\(base64URLEncode(claimsData))"
        let key: _RSA.Signing.PrivateKey
        do {
            key = try _RSA.Signing.PrivateKey(pemRepresentation: config.privateKeyPEM)
        } catch {
            throw TokenError.signingFailed("invalid_rsa_key")
        }

        let signature: _RSA.Signing.RSASignature
        do {
            let digest = SHA256.hash(data: Data(signingInput.utf8))
            signature = try key.signature(for: digest, padding: .insecurePKCS1v1_5)
        } catch {
            throw TokenError.signingFailed("rsa_sign_failed")
        }

        return "\(signingInput).\(base64URLEncode(signature.rawRepresentation))"
    }

    private static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

public final class FCMService: Sendable {
    public static let maxPayloadBytes = 4_096
    public static let defaultCallTTLSeconds = 45
    public static let maxCallTTLSeconds = 300
    public static let maxTTLSeconds = 28 * 24 * 3_600

    public let config: FCMConfig
    private let transport: any FCMTransport
    private let tokenProvider: FCMTokenProvider

    public init(
        config: FCMConfig,
        transport: any FCMTransport,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.config = config
        self.transport = transport
        self.tokenProvider = FCMTokenProvider(config: config, transport: transport, now: now)
    }

    public func send(_ req: PushRequest) async -> PushDeliveryOutcome {
        do {
            return try await dispatchValidated(req)
        } catch let err as ValidationFailure {
            return PushDeliveryOutcome(status: err.status, response: PushResponse(delivered: false, reason: err.reason))
        } catch let err as FCMTokenProvider.TokenError {
            let reason: String
            switch err {
            case .signingFailed(let r): reason = "fcm_\(r)"
            case .exchangeFailed(let r): reason = "fcm_\(r)"
            }
            return PushDeliveryOutcome(status: .badGateway, response: PushResponse(delivered: false, reason: reason))
        } catch {
            return PushDeliveryOutcome(status: .badGateway, response: PushResponse(delivered: false, reason: "fcm_transport_error"))
        }
    }

    private struct ValidationFailure: Error {
        let status: HTTPResponseStatus
        let reason: String
    }

    private struct FCMEnvelope: Encodable {
        let message: FCMMessage
    }

    private struct FCMMessage: Encodable {
        let token: String
        let data: [String: String]
        let android: FCMAndroidConfig
    }

    private struct FCMAndroidConfig: Encodable {
        let priority: String
        let ttl: String?
        let collapse_key: String?
        let restricted_package_name: String
        let direct_boot_ok: Bool
    }

    private struct FCMSuccessResponse: Decodable {
        let name: String?
    }

    private struct FCMErrorEnvelope: Decodable {
        struct ErrorDetail: Decodable {
            let errorCode: String?
        }
        struct InnerError: Decodable {
            let code: Int?
            let message: String?
            let status: String?
            let details: [ErrorDetail]?
        }
        let error: InnerError?
    }

    private func dispatchValidated(_ req: PushRequest) async throws -> PushDeliveryOutcome {
        let target = req.target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard config.allowedTargets.contains(target) else {
            throw ValidationFailure(status: .forbidden, reason: "target_not_allowed")
        }

        let requestedKind = req.kind ?? .alert
        guard requestedKind == .alert || requestedKind == .background else {
            throw ValidationFailure(status: .badRequest, reason: "fcm_requires_alert_or_background_kind")
        }

        let token = req.token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidFCMToken(token) else {
            throw ValidationFailure(status: .badRequest, reason: "invalid_fcm_token")
        }

        let keyId = req.keyId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard APNSService.isValidKeyID(keyId) else {
            throw ValidationFailure(status: .badRequest, reason: "invalid_key_id")
        }

        let ciphertext = req.ciphertext?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !ciphertext.isEmpty, Data(base64Encoded: ciphertext) != nil else {
            throw ValidationFailure(status: .badRequest, reason: "invalid_ciphertext")
        }

        var validatedCollapseKey: String?
        if let rawCollapse = req.collapseId?.trimmingCharacters(in: .whitespacesAndNewlines), !rawCollapse.isEmpty {
            guard APNSService.isValidCollapseID(rawCollapse) else {
                throw ValidationFailure(status: .badRequest, reason: "invalid_collapse_id")
            }
            validatedCollapseKey = rawCollapse
        }

        let urgency = req.urgency ?? .normal
        let androidPriority: String = switch urgency {
        case .call, .high: "HIGH"
        case .normal: requestedKind == .alert ? "HIGH" : "NORMAL"
        case .low: "NORMAL"
        }

        let ttlString: String?
        if urgency == .call {
            let ttl = max(0, min(req.ttlSeconds ?? Self.defaultCallTTLSeconds, Self.maxCallTTLSeconds))
            ttlString = "\(ttl)s"
        } else if let requestedTTL = req.ttlSeconds {
            let ttl = max(0, min(requestedTTL, Self.maxTTLSeconds))
            ttlString = "\(ttl)s"
        } else {
            ttlString = nil
        }

        // Pure data-only payload so TalkFirebaseMessagingService.onMessageReceived always runs
        // (even in background/killed state) and decrypts HPKE locally without leaking plaintext to Google.
        let envelope = FCMEnvelope(
            message: FCMMessage(
                token: token,
                data: [
                    "k": keyId,
                    "c": ciphertext,
                ],
                android: FCMAndroidConfig(
                    priority: androidPriority,
                    ttl: ttlString,
                    collapse_key: validatedCollapseKey,
                    restricted_package_name: target,
                    direct_boot_ok: true
                )
            )
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let payloadData = try encoder.encode(envelope)
        guard payloadData.count <= Self.maxPayloadBytes else {
            throw ValidationFailure(status: .payloadTooLarge, reason: "payload_too_large")
        }

        var response = try await sendWithBearer(payloadData: payloadData, forceRefresh: false)
        if response.status == .unauthorized {
            await tokenProvider.invalidate()
            response = try await sendWithBearer(payloadData: payloadData, forceRefresh: true)
        }

        return Self.mapResponse(response)
    }

    private func sendWithBearer(payloadData: Data, forceRefresh: Bool) async throws -> FCMHTTPResponse {
        let accessToken = try await tokenProvider.accessToken(forceRefresh: forceRefresh)
        return try await transport.post(
            url: config.messagesSendURL,
            headers: [
                ("Authorization", "Bearer \(accessToken)"),
                ("Content-Type", "application/json; charset=utf-8"),
                ("Accept", "application/json"),
            ],
            body: payloadData,
            timeoutSeconds: 8
        )
    }

    private static func mapResponse(_ response: FCMHTTPResponse) -> PushDeliveryOutcome {
        if (200 ..< 300).contains(response.status.code) {
            let parsed = try? JSONDecoder().decode(FCMSuccessResponse.self, from: response.body)
            return PushDeliveryOutcome(
                status: .ok,
                response: PushResponse(
                    delivered: true,
                    unregistered: false,
                    apnsId: parsed?.name
                )
            )
        }

        let parsedError = try? JSONDecoder().decode(FCMErrorEnvelope.self, from: response.body)
        let fcmCode = parsedError?.error?.details?.compactMap(\.errorCode).first
        let rpcStatus = parsedError?.error?.status
        let message = parsedError?.error?.message?.lowercased() ?? ""
        let reason = fcmCode ?? rpcStatus ?? "fcm_http_\(response.status.code)"

        if response.status == .notFound
            || fcmCode == "UNREGISTERED"
            || (fcmCode == "INVALID_ARGUMENT" && message.contains("registration token"))
            || (rpcStatus == "INVALID_ARGUMENT" && message.contains("registration token"))
        {
            return PushDeliveryOutcome(
                status: .gone,
                response: PushResponse(delivered: false, unregistered: true, reason: reason)
            )
        }

        if response.status == .tooManyRequests || fcmCode == "QUOTA_EXCEEDED" {
            return PushDeliveryOutcome(
                status: .tooManyRequests,
                response: PushResponse(delivered: false, reason: reason)
            )
        }

        if response.status == .unauthorized || response.status == .forbidden || fcmCode == "SENDER_ID_MISMATCH" || fcmCode == "THIRD_PARTY_AUTH_ERROR" {
            return PushDeliveryOutcome(
                status: .badGateway,
                response: PushResponse(delivered: false, reason: reason)
            )
        }

        if response.status == .badRequest {
            return PushDeliveryOutcome(
                status: .badRequest,
                response: PushResponse(delivered: false, reason: reason)
            )
        }

        return PushDeliveryOutcome(
            status: response.status == .serviceUnavailable ? .serviceUnavailable : .badGateway,
            response: PushResponse(delivered: false, reason: reason)
        )
    }

    static func isValidFCMToken(_ token: String) -> Bool {
        let count = token.utf8.count
        guard (16 ... 512).contains(count) else { return false }
        return token.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
            && token.rangeOfCharacter(from: .controlCharacters) == nil
    }
}
