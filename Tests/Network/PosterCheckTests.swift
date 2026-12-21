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
import XCTest
@preconcurrency import SwiftyJSON

@testable import OpenID4VP

final class PosterCheckTests: XCTestCase {

  private let request = URLRequest(url: URL(string: "https://verifier.example/response")!)

  func testCheck_WhenVerifierAccepts_ThenSucceedsWithTheRedirectURI() async throws {
    let session = NetworkingMock(json: ["redirect_uri": "https://verifier.example/done"], statusCode: 200)

    let (description, accepted) = try await Poster(session: session).check(key: "redirect_uri", request: request).get()

    XCTAssertTrue(accepted)
    XCTAssertEqual(description, "https://verifier.example/done")
  }

  func testCheck_WhenVerifierRejects_ThenSucceedsAsNotAccepted() async throws {
    let session = NetworkingMock(json: ["error": "invalid_request"], statusCode: 400)

    let (_, accepted) = try await Poster(session: session).check(key: "redirect_uri", request: request).get()

    XCTAssertFalse(accepted)
  }

  func testCheck_WhenTheAnswerIsTransient_ThenFailsWithItsStatusCode() async {
    for statusCode in [408, 429, 503, 504] {
      let session = NetworkingMock(json: [:], statusCode: statusCode)

      let result = await Poster(session: session).check(key: "redirect_uri", request: request)

      guard case .failure(.invalidStatusCode(let url, let code, _)) = result else {
        XCTFail("Expected invalidStatusCode for \(statusCode), got \(result)")
        continue
      }
      XCTAssertEqual(code, statusCode)
      XCTAssertEqual(url, request.url)
    }
  }

  func testCheck_WhenUnavailableWithARedirectURI_ThenFailsInsteadOfRedirecting() async {
    let session = NetworkingMock(json: ["redirect_uri": "https://verifier.example/done"], statusCode: 503)

    let result = await Poster(session: session).check(key: "redirect_uri", request: request)

    guard case .failure(.invalidStatusCode(let url, 503, _)) = result else {
      return XCTFail("Expected invalidStatusCode 503, got \(result)")
    }
    XCTAssertEqual(url, request.url)
  }

  func testCheck_WhenServerFailsOtherwise_ThenStillSucceedsAsNotAccepted() async throws {
    // Only the listed statuses fail the post; a 500 stays a verifier rejection as before.
    let session = NetworkingMock(json: ["error": "server_error"], statusCode: 500)

    let (_, accepted) = try await Poster(session: session).check(key: "redirect_uri", request: request).get()

    XCTAssertFalse(accepted)
  }
}
