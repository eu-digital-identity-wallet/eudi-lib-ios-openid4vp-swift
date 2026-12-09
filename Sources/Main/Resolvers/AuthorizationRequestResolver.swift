/*
 * Copyright (c) 2023 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import Foundation
import JOSESwift

public protocol AuthorizationRequestResolving: Sendable {
  func resolve(
    walletConfiguration: OpenId4VPConfiguration,
    unvalidatedRequest: UnvalidatedRequest,
    fetcher: any Fetching,
    poster: any Posting
  ) async -> AuthorizationRequest
}

public actor AuthorizationRequestResolver: AuthorizationRequestResolving {

  public init() {}

  public func resolve(
    walletConfiguration: OpenId4VPConfiguration,
    unvalidatedRequest: UnvalidatedRequest,
    fetcher: any Fetching,
    poster: any Posting
  ) async -> AuthorizationRequest {

    let clientMetaDataValidator: ClientMetaDataValidator = .init()
    let clientAuthenticator: ClientAuthenticator = .init(
      config: walletConfiguration
    )
    let requestAuthenticator: RequestAuthenticator = .init(
      config: walletConfiguration,
      clientAuthenticator: clientAuthenticator
    )

    let fetchedRequest: FetchedRequest
    do {
      fetchedRequest = try await fetchRequest(
        config: walletConfiguration,
        unvalidatedRequest: unvalidatedRequest,
        fetcher: fetcher,
        poster: poster
      )
    } catch let validationError as ValidationError {
      // Pass through typed ValidationError unchanged
      return .invalidResolution(
        error: validationError,
        dispatchDetails: nil
      )
    } catch {
      return .invalidResolution(
        error: (error as? AuthorizationRequestError) ?? ValidationError.validationError(error.localizedDescription),
        dispatchDetails: nil
      )
    }

    let authorizedRequest: AuthenticatedRequest
    do {
      authorizedRequest = try await authenticateRequest(
        requestAuthenticator: requestAuthenticator,
        config: walletConfiguration,
        fetchedRequest: fetchedRequest
      )
    } catch let validationError as ValidationError {
      // Pass through typed ValidationError unchanged
      let dispatchDetails: ErrorDispatchDetails? = switch walletConfiguration.errorDispatchPolicy {
      case .allClients:
        optionalDispatchDetails(
          config: walletConfiguration,
          fetchedRequest: fetchedRequest
        )
      case .onlyAuthenticatedClients:
        nil
      }
      return .invalidResolution(
        error: validationError,
        dispatchDetails: dispatchDetails
      )
    } catch {
      let dispatchDetails: ErrorDispatchDetails? = switch walletConfiguration.errorDispatchPolicy {
      case .allClients:
        optionalDispatchDetails(
          config: walletConfiguration,
          fetchedRequest: fetchedRequest
        )
      case .onlyAuthenticatedClients:
        nil
      }
      return .invalidResolution(
        error: (error as? AuthorizationRequestError) ?? ValidationError.validationError(error.localizedDescription),
        dispatchDetails: dispatchDetails
      )
    }

    let validatedClientMetaData: ClientMetaData.Validated?
    let clientMetaData = authorizedRequest.requestObject.clientMetaData
    let responseMode = try? ResponseMode(
      authorizationRequestData: authorizedRequest.requestObject
    )
    
    // If clientMetaData is nil, we assume the client does not provide any metadata.
    if let clientMetaData {
      do {
        validatedClientMetaData = try await validateClientMetaData(
          validator: clientMetaDataValidator,
          clientMetaData: clientMetaData,
          responseMode: responseMode,
          responseEncryptionConfiguration: walletConfiguration.responseEncryptionConfiguration
        )
      } catch {
        return .invalidResolution(
          error: ValidationError.invalidClientMetadata,
          dispatchDetails: optionalDispatchDetails(
            config: walletConfiguration,
            requestObject: authorizedRequest.requestObject
          )
        )
      }
    } else {
      validatedClientMetaData = ClientMetaData.Validated(
        vpFormatsSupported: try! .default()
      )
    }

    guard let validatedClientMetaData = validatedClientMetaData else {
      return .invalidResolution(
        error: ValidationError.invalidClientMetadata,
        dispatchDetails: optionalDispatchDetails(
          config: walletConfiguration,
          requestObject: authorizedRequest.requestObject
        )
      )
    }

    // A redirect_uri next to direct_post MUST be answered with invalid_request.
    // The response_uri comes from the authenticated request object. No encryption specification exists
    // for the conflicting response mode, so the error is sent unencrypted (§8.3.1).
    if let responseURI = authorizedRequest.requestObject.conflictingDirectPostResponseUri {
      return .invalidResolution(
        error: ValidationError.validationError("redirect_uri must not be present when response_mode is direct_post"),
        dispatchDetails: ErrorDispatchDetails(
          responseMode: .directPost(responseURI: responseURI),
          nonce: authorizedRequest.requestObject.nonce,
          state: authorizedRequest.requestObject.state,
          clientId: authorizedRequest.client.id
        )
      )
    }

    guard
      let unvalidatedResponseType = authorizedRequest.requestObject.responseType,
      let responseType = ResponseType(rawValue: unvalidatedResponseType)
    else {
      return .invalidResolution(
        error: ValidationError.missingResponseType,
        dispatchDetails: authenticatedDispatchDetails(
          requestObject: authorizedRequest.requestObject,
          clientId: authorizedRequest.client.id,
          clientMetaData: validatedClientMetaData
        )
      )
    }

    guard let nonce = authorizedRequest.requestObject.nonce else {
      return .invalidResolution(
        error: ValidationError.missingNonce,
        dispatchDetails: authenticatedDispatchDetails(
          requestObject: authorizedRequest.requestObject,
          clientId: authorizedRequest.client.id,
          clientMetaData: validatedClientMetaData
        )
      )
    }

    let validated: ValidatedRequestData
    do {
      validated = try await createValidatedAuthorizationRequest(
        responseType: responseType,
        config: walletConfiguration,
        requestAuthenticator: requestAuthenticator,
        authorizedRequest: authorizedRequest,
        nonce: nonce,
        clientMetaData: validatedClientMetaData
      )
    } catch let validationError as ValidationError {
      // Pass through typed ValidationError unchanged
      return .invalidResolution(
        error: validationError,
        dispatchDetails: authenticatedDispatchDetails(
          requestObject: authorizedRequest.requestObject,
          clientId: authorizedRequest.client.id,
          clientMetaData: validatedClientMetaData
        )
      )
    } catch {
      return .invalidResolution(
        error: (error as? AuthorizationRequestError) ?? ValidationError.validationError(error.localizedDescription),
        dispatchDetails: ErrorDispatchDetails(
          responseMode: responseMode,
          nonce: authorizedRequest.requestObject.nonce,
          state: authorizedRequest.requestObject.state,
          clientId: authorizedRequest.client.id,
          responseEncryptionSpecification: validatedClientMetaData.responseEncryptionSpecification
        )
      )
    }

    let resolved: ResolvedRequestData
    do {
      resolved = try await resolveRequest(
        config: walletConfiguration,
        validatedClientMetaData: validatedClientMetaData,
        validatedAuthorizationRequest: validated
      )
    } catch let validationError as ValidationError {
      // Pass through typed ValidationError unchanged
      return .invalidResolution(
        error: validationError,
        dispatchDetails: optionalDispatchDetails(
          validatedRequestObject: validated,
          clientMetaData: validatedClientMetaData,
          config: walletConfiguration
        )
      )
    } catch {
      return .invalidResolution(
        error: (error as? AuthorizationRequestError) ?? ValidationError.validationError(error.localizedDescription),
        dispatchDetails: optionalDispatchDetails(
          validatedRequestObject: validated,
          clientMetaData: validatedClientMetaData,
          config: walletConfiguration
        )
      )
    }

    // Authorize the request if WRPRC policy is configured
    let authorizationResult: AuthorizationResult
    do {
      authorizationResult = try await authorizeRequest(
        config: walletConfiguration,
        resolved: resolved
      )
    } catch let validationError as ValidationError {
      // Pass through typed ValidationError unchanged
      return .invalidResolution(
        error: validationError,
        dispatchDetails: optionalDispatchDetails(
          validatedRequestObject: validated,
          clientMetaData: validatedClientMetaData,
          config: walletConfiguration
        )
      )
    } catch {
      return .invalidResolution(
        error: (error as? AuthorizationRequestError) ?? ValidationError.validationError(error.localizedDescription),
        dispatchDetails: optionalDispatchDetails(
          validatedRequestObject: validated,
          clientMetaData: validatedClientMetaData,
          config: walletConfiguration
        )
      )
    }

    return buildFinalRequest(
      fetchedRequest: fetchedRequest,
      resolved: resolved,
      warnings: authorizationResult.warnings
    )
  }

  private func fetchRequest(
    config: OpenId4VPConfiguration,
    unvalidatedRequest: UnvalidatedRequest,
    fetcher: any Fetching,
    poster: any Posting
  ) async throws -> FetchedRequest {
    try await RequestFetcher(
      config: config,
      fetcher: fetcher,
      poster: poster,
    ).fetchRequest(request: unvalidatedRequest)
  }

  private func authenticateRequest(
    requestAuthenticator: RequestAuthenticator,
    config: OpenId4VPConfiguration,
    fetchedRequest: FetchedRequest
  ) async throws -> AuthenticatedRequest {
    return try await requestAuthenticator.authenticate(
      fetchRequest: fetchedRequest
    )
  }

  private func validateClientMetaData(
    validator: ClientMetaDataValidator,
    clientMetaData: String?,
    responseMode: ResponseMode?,
    responseEncryptionConfiguration: ResponseEncryptionConfiguration
  ) async throws -> ClientMetaData.Validated? {
    guard let clientMetaData else {
      throw ValidationError.invalidClientMetadata
    }
    let metaData: ClientMetaData = try .init(
      metaDataString: clientMetaData
    )
    return try await validator.validate(
      clientMetaData: metaData,
      responseMode: responseMode,
      responseEncryptionConfiguration: responseEncryptionConfiguration
    )
  }

  private func createValidatedAuthorizationRequest(
    responseType: ResponseType,
    config: OpenId4VPConfiguration,
    requestAuthenticator: RequestAuthenticator,
    authorizedRequest: AuthenticatedRequest,
    nonce: String,
    clientMetaData: ClientMetaData.Validated
  ) async throws -> ValidatedRequestData {
    let clientId = authorizedRequest.client.id.originalClientId

    switch responseType {
    case .vpToken:
      return try await requestAuthenticator.createVpToken(
        clientId: clientId,
        client: authorizedRequest.client,
        nonce: nonce,
        requestObject: authorizedRequest.requestObject,
        clientMetaData: clientMetaData
      )
    default:
      throw ValidationError.unsupportedResponseType(responseType.rawValue)
    }
  }

  private func resolveRequest(
    config: OpenId4VPConfiguration,
    validatedClientMetaData: ClientMetaData.Validated,
    validatedAuthorizationRequest: ValidatedRequestData
  ) async throws -> ResolvedRequestData {
    try await .init(
      walletConfiguration: config,
      vpConfiguration: config.vpConfiguration,
      validatedClientMetaData: validatedClientMetaData,
      validatedAuthorizationRequest: validatedAuthorizationRequest
    )
  }

  private func authorizeRequest(
    config: OpenId4VPConfiguration,
    resolved: ResolvedRequestData
  ) async throws -> AuthorizationResult {
    let authorizer = RequestAuthorizer(policy: config.registrationCertificatePolicy)
    return try await authorizer.authorize(resolvedRequest: resolved)
  }

  private func buildFinalRequest(
    fetchedRequest: FetchedRequest,
    resolved: ResolvedRequestData,
    warnings: [String: [PolicyViolation]] = [:]
  ) -> AuthorizationRequest {
    switch fetchedRequest {
    case .plain:
      return .notSecured(data: resolved, warnings: warnings)
    case .jwtSecured:
      return .jwt(request: resolved, warnings: warnings)
    }
  }
}

internal extension AuthorizationRequestResolver {

  /**
   * Creates an invalid resolution for errors that manifested while trying to authenticate a Client.
   * Plain requests carry their response_uri unsigned, so it is extracted as is.
   * JWT-secured requests are not verified yet: their response_uri may be attacker-controlled.
   * It is only used with ErrorDispatchPolicy.allClients, and the error response is sent unencrypted
   * (OpenID4VP 1.0 §8.3.1), as the verifier's encryption key is not validated at this point.
   */
  func optionalDispatchDetails(
    config: OpenId4VPConfiguration,
    fetchedRequest: FetchedRequest
  ) -> ErrorDispatchDetails? {
    switch fetchedRequest {
    case .plain(let requestObject):
      return optionalDispatchDetails(
        config: config,
        requestObject: requestObject
      )
    case .jwtSecured(_, let jwt):
      // Defensive: callers already gate on allClients, never extract from an unverified JWT otherwise
      guard case .allClients = config.errorDispatchPolicy else { return nil }
      guard
        let requestObject = JWTDecoder.decodeJWT(jwt),
        let requestedMode = requestObject.validatedResponseMode
      else { return nil }
      // The verifier's encryption key is not validated here; OpenID4VP 1.0 §8.3.1 allows an unencrypted error response
      let responseMode: ResponseMode = if case .directPostJWT(let uri) = requestedMode {
        .directPost(responseURI: uri)
      } else {
        requestedMode
      }
      return ErrorDispatchDetails(
        responseMode: responseMode,
        nonce: requestObject.nonce,
        state: requestObject.state,
        clientId: requestObject.clientId.flatMap { try? VerifierId.parse(clientId: $0).get() }
      )
    }
  }

  func optionalDispatchDetails(
    config: OpenId4VPConfiguration,
    requestObject: UnvalidatedRequestObject
  ) -> ErrorDispatchDetails? {
    guard let requestedMode = requestObject.validatedResponseMode else { return nil }
    let responseMode: ResponseMode = if case .directPostJWT(let uri) = requestedMode {
      .directPost(responseURI: uri)
    } else {
      requestedMode
    }

    return ErrorDispatchDetails(
      responseMode: responseMode,
      nonce: requestObject.nonce,
      state: requestObject.state,
      clientId: requestObject.clientId.flatMap { id in
        let verifierId = VerifierId.parse(clientId: id)
        switch verifierId {
        case .success(let verifierId):
          return verifierId
        case .failure:
          return nil
        }
      }
    )
  }

  func optionalDispatchDetails(
    validatedRequestObject: ValidatedRequestData,
    clientMetaData: ClientMetaData.Validated?,
    config: OpenId4VPConfiguration
  ) -> ErrorDispatchDetails? {
    .init(
      responseMode: validatedRequestObject.responseMode,
      nonce: validatedRequestObject.nonce,
      state: validatedRequestObject.state,
      clientId: validatedRequestObject.clientId,
      responseEncryptionSpecification: clientMetaData?.responseEncryptionSpecification
    )
  }

  /// Dispatch details for errors found after the client was authenticated and its metadata validated.
  func authenticatedDispatchDetails(
    requestObject: UnvalidatedRequestObject,
    clientId: VerifierId,
    clientMetaData: ClientMetaData.Validated
  ) -> ErrorDispatchDetails? {
    guard let requestedMode = requestObject.validatedResponseMode else { return nil }
    let encryption = clientMetaData.responseEncryptionSpecification
    // OpenID4VP 1.0 §8.3.1: if the Wallet cannot encrypt, it MAY send the error unencrypted as per §8.2
    let responseMode: ResponseMode = if case .directPostJWT(let uri) = requestedMode, encryption == nil {
      .directPost(responseURI: uri)
    } else {
      requestedMode
    }
    return ErrorDispatchDetails(
      responseMode: responseMode,
      nonce: requestObject.nonce,
      state: requestObject.state,
      clientId: clientId,
      responseEncryptionSpecification: encryption
    )
  }
}
