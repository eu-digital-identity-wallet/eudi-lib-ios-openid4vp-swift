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

// Copied from eudi-lib-ios-openid4vci-swift. Internal on purpose: OpenID4VCI exports the same public name,
// and clients importing both modules would get an ambiguous type.
struct HTTPStatusCode {

  // Informational (1xx)
  static let `continue` = 100
  static let switchingProtocols = 101
  static let processing = 102
  static let earlyHints = 103

  // Success (2xx)
  static let ok = 200
  static let created = 201
  static let accepted = 202
  static let nonAuthoritativeInformation = 203
  static let noContent = 204
  static let resetContent = 205
  static let partialContent = 206
  static let multiStatus = 207
  static let alreadyReported = 208
  static let imUsed = 226

  // Redirection (3xx)
  static let multipleChoices = 300
  static let movedPermanently = 301
  static let found = 302
  static let seeOther = 303
  static let notModified = 304
  static let useProxy = 305
  static let temporaryRedirect = 307
  static let permanentRedirect = 308

  // Client Error (4xx)
  static let badRequest = 400
  static let unauthorized = 401
  static let paymentRequired = 402
  static let forbidden = 403
  static let notFound = 404
  static let methodNotAllowed = 405
  static let notAcceptable = 406
  static let proxyAuthenticationRequired = 407
  static let requestTimeout = 408
  static let conflict = 409
  static let gone = 410
  static let lengthRequired = 411
  static let preconditionFailed = 412
  static let payloadTooLarge = 413
  static let uriTooLong = 414
  static let unsupportedMediaType = 415
  static let rangeNotSatisfiable = 416
  static let expectationFailed = 417
  static let imATeapot = 418
  static let misdirectedRequest = 421
  static let unprocessableEntity = 422
  static let locked = 423
  static let failedDependency = 424
  static let tooEarly = 425
  static let upgradeRequired = 426
  static let preconditionRequired = 428
  static let tooManyRequests = 429
  static let requestHeaderFieldsTooLarge = 431
  static let unavailableForLegalReasons = 451

  // Server Error (5xx)
  static let internalServerError = 500
  static let notImplemented = 501
  static let badGateway = 502
  static let serviceUnavailable = 503
  static let gatewayTimeout = 504
  static let httpVersionNotSupported = 505
  static let variantAlsoNegotiates = 506
  static let insufficientStorage = 507
  static let loopDetected = 508
  static let notExtended = 510
  static let networkAuthenticationRequired = 511
}
