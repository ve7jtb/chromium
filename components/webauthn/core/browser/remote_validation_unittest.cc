// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "components/webauthn/core/browser/remote_validation.h"

#include "base/functional/callback_helpers.h"
#include "base/run_loop.h"
#include "base/strings/strcat.h"
#include "base/test/bind.h"
#include "base/test/metrics/histogram_tester.h"
#include "base/test/mock_callback.h"
#include "base/test/task_environment.h"
#include "base/test/test_future.h"
#include "net/url_request/redirect_info.h"
#include "services/network/public/cpp/weak_wrapper_shared_url_loader_factory.h"
#include "services/network/public/mojom/content_security_policy.mojom.h"
#include "services/network/public/mojom/url_response_head.mojom.h"
#include "services/network/test/test_url_loader_factory.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "url/gurl.h"
#include "url/origin.h"
#include "url/url_util.h"

namespace webauthn {
namespace {

class RemoteValidationTest : public testing::Test {
 protected:
  base::test::TaskEnvironment task_environment_;
  network::TestURLLoaderFactory test_url_loader_factory_;
  scoped_refptr<network::SharedURLLoaderFactory> shared_url_loader_factory_ =
      base::MakeRefCounted<network::WeakWrapperSharedURLLoaderFactory>(
          &test_url_loader_factory_);
};

constexpr char kIwaOrigin[] =
    "isolated-app://"
    "aj2ncwirtvyf4zn2hxc2c2gqps6cmcap77dpanzkgh2tlfj7inkqaaic";
constexpr char kOtherIwaOrigin[] =
    "isolated-app://"
    "aerugqztij5biqquuk3mfwpsaibuegaqcitgfchwuosuofdjabzqaaic";

class RemoteValidationIsolatedAppTest : public RemoteValidationTest {
 protected:
  RemoteValidationIsolatedAppTest() {
    url::AddStandardScheme("isolated-app", url::SCHEME_WITH_HOST);
  }

  url::ScopedSchemeRegistryForTests scheme_registry_;
};

TEST_F(RemoteValidationIsolatedAppTest, ExactOriginMatch) {
  const std::string json =
      base::StrCat({R"({"origins": [")", kIwaOrigin, R"("]})"});
  const auto caller = url::Origin::Create(GURL(kIwaOrigin));
  ASSERT_FALSE(caller.opaque());
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(caller, json),
            ValidationStatus::kSuccess);
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                url::Origin::Create(GURL(kOtherIwaOrigin)), json),
            ValidationStatus::kNoJsonMatch);
  // Listing an app must not authorize an HTTPS origin with the same host.
  EXPECT_EQ(
      RemoteValidation::ValidateWellKnownJSON(
          url::Origin::Create(GURL(base::StrCat({"https://", caller.host()}))),
          json),
      ValidationStatus::kNoJsonMatch);
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(url::Origin(), json),
            ValidationStatus::kNoJsonMatch);
}

TEST_F(RemoteValidationIsolatedAppTest, RequiresExplicitAppAuthorization) {
  const auto caller = url::Origin::Create(GURL(kIwaOrigin));
  for (const char* json : {
           R"({"origins": []})",
           R"({"origins": ["https://sbdservices.org"]})",
           R"({"origins": ["isolated-app://*"]})",
           R"({"origins": ["isolated-app:"]})",
           R"({"origins": ["not a URL"]})",
       }) {
    SCOPED_TRACE(json);
    EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(caller, json),
              ValidationStatus::kNoJsonMatch);
  }
  EXPECT_EQ(
      RemoteValidation::ValidateWellKnownJSON(caller, R"({"origins": [42]})"),
      ValidationStatus::kJsonParseError);
}

TEST_F(RemoteValidationIsolatedAppTest, SharesLabelLimitWithWebOrigins) {
  const auto caller = url::Origin::Create(GURL(kIwaOrigin));
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                caller, base::StrCat({R"({"origins": ["https://a.com",
                  "https://b.com", "https://c.com", "https://d.com", ")",
                                      kIwaOrigin, R"("]})"})),
            ValidationStatus::kSuccess);
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                caller, base::StrCat({R"({"origins": ["https://a.com",
                  "https://b.com", "https://c.com", "https://d.com",
                  "https://e.com", ")",
                                      kIwaOrigin, R"("]})"})),
            ValidationStatus::kNoJsonMatchHitLimits);
  // An app consumes a slot even when the caller is a web origin.
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                url::Origin::Create(GURL("https://e.com")),
                base::StrCat({R"({"origins": [")", kIwaOrigin,
                              R"(", "https://a.com", "https://b.com",
                  "https://c.com", "https://d.com", "https://e.com"]})"})),
            ValidationStatus::kNoJsonMatchHitLimits);
}

TEST_F(RemoteValidationIsolatedAppTest, DuplicateAppsShareSlot) {
  const auto caller = url::Origin::Create(GURL(kIwaOrigin));
  const std::string json = base::StrCat(
      {R"({"origins": [")", kOtherIwaOrigin, R"(", ")", kOtherIwaOrigin,
       R"(", "https://a.com", "https://b.com", "https://c.com", ")", kIwaOrigin,
       R"("]})"});
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(caller, json),
            ValidationStatus::kSuccess);
}

TEST_F(RemoteValidationIsolatedAppTest, DistinctAppsConsumeDistinctSlots) {
  const auto caller = url::Origin::Create(GURL(kIwaOrigin));
  std::string json = R"({"origins": [)";
  std::string other_host = url::Origin::Create(GURL(kOtherIwaOrigin)).host();
  for (char first = 'a'; first <= 'e'; ++first) {
    other_host[0] = first;
    json += base::StrCat({R"("isolated-app://)", other_host, R"(",)"});
    if (first == 'd') {
      EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                    caller, base::StrCat({json, R"(")", kIwaOrigin, R"("]})"})),
                ValidationStatus::kSuccess);
    }
  }
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                caller, base::StrCat({json, R"(")", kIwaOrigin, R"("]})"})),
            ValidationStatus::kNoJsonMatchHitLimits);
}

TEST_F(RemoteValidationIsolatedAppTest, AppLabelsDoNotCollideWithDnsLabels) {
  const auto caller = url::Origin::Create(GURL("https://d.com"));
  const std::string other_host =
      url::Origin::Create(GURL(kOtherIwaOrigin)).host();
  const std::string json = base::StrCat(
      {R"({"origins": [")", kOtherIwaOrigin, R"(", "https://)", other_host,
       R"(.com", "https://a.com", "https://b.com", "https://c.com",
          "https://d.com"]})"});
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(caller, json),
            ValidationStatus::kNoJsonMatchHitLimits);
}

TEST_F(RemoteValidationIsolatedAppTest, WebOriginLabelGroupingIsUnchanged) {
  const auto caller = url::Origin::Create(GURL("https://foo.com"));
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                caller, R"({"origins": ["https://foo.co.uk", "https://foo.de",
                  "https://foo.in", "https://foo.net", "https://foo.org",
                  "https://foo.com"]})"),
            ValidationStatus::kSuccess);
  EXPECT_EQ(RemoteValidation::ValidateWellKnownJSON(
                caller, R"({"origins": ["https://a.com", "https://b.com",
                  "https://c.com", "https://d.com", "https://e.com",
                  "https://foo.com"]})"),
            ValidationStatus::kNoJsonMatchHitLimits);
}

TEST_F(RemoteValidationIsolatedAppTest, FetchAuthorizationFromRpDomain) {
  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL(kIwaOrigin)), "sbdservices.org",
      shared_url_loader_factory_, /*content_security_policies=*/{},
      /*log_use_counter_callback=*/base::DoNothing(), future.GetCallback());

  auto head = network::mojom::URLResponseHead::New();
  head->mime_type = "application/json";
  test_url_loader_factory_.AddResponse(
      GURL("https://sbdservices.org/.well-known/webauthn"), std::move(head),
      base::StrCat({R"({"origins": [")", kIwaOrigin, R"("]})"}),
      network::URLLoaderCompletionStatus(net::OK));
  EXPECT_EQ(future.Get(), ValidationStatus::kSuccess);
}

TEST_F(RemoteValidationIsolatedAppTest, FetchRequiresExplicitAppAuthorization) {
  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL(kIwaOrigin)), "sbdservices.org",
      shared_url_loader_factory_, /*content_security_policies=*/{},
      /*log_use_counter_callback=*/base::DoNothing(), future.GetCallback());

  auto head = network::mojom::URLResponseHead::New();
  head->mime_type = "application/json";
  test_url_loader_factory_.AddResponse(
      GURL("https://sbdservices.org/.well-known/webauthn"), std::move(head),
      base::StrCat({R"({"origins": ["https://sbdservices.org", ")",
                    kOtherIwaOrigin, R"("]})"}),
      network::URLLoaderCompletionStatus(net::OK));
  EXPECT_EQ(future.Get(), ValidationStatus::kNoJsonMatch);
}

TEST_F(RemoteValidationIsolatedAppTest, FetchRequiresJsonContentType) {
  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL(kIwaOrigin)), "sbdservices.org",
      shared_url_loader_factory_, /*content_security_policies=*/{},
      /*log_use_counter_callback=*/base::DoNothing(), future.GetCallback());

  auto head = network::mojom::URLResponseHead::New();
  head->mime_type = "text/html";
  test_url_loader_factory_.AddResponse(
      GURL("https://sbdservices.org/.well-known/webauthn"), std::move(head),
      base::StrCat({R"({"origins": [")", kIwaOrigin, R"("]})"}),
      network::URLLoaderCompletionStatus(net::OK));
  EXPECT_EQ(future.Get(), ValidationStatus::kWrongContentType);
}

TEST_F(RemoteValidationTest, CspDisallowedInitial) {
  base::HistogramTester histograms;
  base::MockRepeatingClosure log_use_counter;
  EXPECT_CALL(log_use_counter, Run()).Times(1);

  std::vector<network::mojom::ContentSecurityPolicyPtr> policies;
  auto policy = network::mojom::ContentSecurityPolicy::New();
  policy->header = network::mojom::ContentSecurityPolicyHeader::New();
  policy->header->type = network::mojom::ContentSecurityPolicyType::kEnforce;
  policy->self_origin = network::mojom::CSPSource::New("https", "example.com",
                                                       443, "", false, false);
  auto source_list = network::mojom::CSPSourceList::New();
  source_list->sources.push_back(network::mojom::CSPSource::New(
      "https", "allowed.com", 443, "", false, false));
  policy->directives[network::mojom::CSPDirectiveName::ConnectSrc] =
      std::move(source_list);
  policies.push_back(std::move(policy));

  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL("https://example.com")), "disallowed.com",
      shared_url_loader_factory_, std::move(policies), log_use_counter.Get(),
      future.GetCallback());

  test_url_loader_factory_.AddResponse(
      "https://disallowed.com/.well-known/webauthn", "");
  EXPECT_TRUE(future.Wait());

  histograms.ExpectUniqueSample("WebAuthentication.CspAllow.Remote", false, 1);
}

TEST_F(RemoteValidationTest, CspAllowedInitial) {
  base::HistogramTester histograms;
  base::MockRepeatingClosure log_use_counter;
  EXPECT_CALL(log_use_counter, Run()).Times(0);

  std::vector<network::mojom::ContentSecurityPolicyPtr> policies;
  auto policy = network::mojom::ContentSecurityPolicy::New();
  policy->header = network::mojom::ContentSecurityPolicyHeader::New();
  policy->header->type = network::mojom::ContentSecurityPolicyType::kEnforce;
  policy->self_origin = network::mojom::CSPSource::New("https", "example.com",
                                                       443, "", false, false);
  auto source_list = network::mojom::CSPSourceList::New();
  source_list->sources.push_back(network::mojom::CSPSource::New(
      "https", "allowed.com", 443, "", false, false));
  policy->directives[network::mojom::CSPDirectiveName::ConnectSrc] =
      std::move(source_list);
  policies.push_back(std::move(policy));

  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL("https://example.com")), "allowed.com",
      shared_url_loader_factory_, std::move(policies), log_use_counter.Get(),
      future.GetCallback());

  test_url_loader_factory_.AddResponse(
      "https://allowed.com/.well-known/webauthn", "");
  EXPECT_TRUE(future.Wait());

  histograms.ExpectUniqueSample("WebAuthentication.CspAllow.Remote", true, 1);
}

TEST_F(RemoteValidationTest, CspDisallowedRedirect) {
  base::HistogramTester histograms;
  base::MockRepeatingClosure log_use_counter;
  // Called once for the redirect.
  EXPECT_CALL(log_use_counter, Run()).Times(1);

  std::vector<network::mojom::ContentSecurityPolicyPtr> policies;
  auto policy = network::mojom::ContentSecurityPolicy::New();
  policy->header = network::mojom::ContentSecurityPolicyHeader::New();
  policy->header->type = network::mojom::ContentSecurityPolicyType::kEnforce;
  policy->self_origin = network::mojom::CSPSource::New("https", "example.com",
                                                       443, "", false, false);
  auto source_list = network::mojom::CSPSourceList::New();
  source_list->sources.push_back(network::mojom::CSPSource::New(
      "https", "allowed.com", 443, "", false, false));
  policy->directives[network::mojom::CSPDirectiveName::ConnectSrc] =
      std::move(source_list);
  policies.push_back(std::move(policy));

  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL("https://example.com")), "allowed.com",
      shared_url_loader_factory_, std::move(policies), log_use_counter.Get(),
      future.GetCallback());

  net::RedirectInfo redirect_info;
  redirect_info.new_url = GURL("https://disallowed.com/somewhere");
  redirect_info.status_code = 302;

  network::TestURLLoaderFactory::Redirects redirects;
  redirects.emplace_back(redirect_info, network::mojom::URLResponseHead::New());

  test_url_loader_factory_.AddResponse(
      GURL("https://allowed.com/.well-known/webauthn"),
      network::mojom::URLResponseHead::New(), "",
      network::URLLoaderCompletionStatus(net::OK), std::move(redirects));
  EXPECT_TRUE(future.Wait());

  histograms.ExpectUniqueSample("WebAuthentication.CspAllow.Remote", false, 1);
}

TEST_F(RemoteValidationTest, RejectNonHttpsRedirect) {
  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL("https://example.com")), "allowed.com",
      shared_url_loader_factory_, /*content_security_policies=*/{},
      /*log_use_counter_callback=*/base::DoNothing(), future.GetCallback());

  net::RedirectInfo redirect_info;
  redirect_info.new_url = GURL("http://insecure.com/.well-known/webauthn");
  redirect_info.status_code = 302;

  network::TestURLLoaderFactory::Redirects redirects;
  redirects.emplace_back(redirect_info, network::mojom::URLResponseHead::New());

  auto head = network::mojom::URLResponseHead::New();
  head->mime_type = "application/json";

  test_url_loader_factory_.AddResponse(
      GURL("https://allowed.com/.well-known/webauthn"), std::move(head),
      R"({"origins": ["https://example.com"]})",
      network::URLLoaderCompletionStatus(net::OK), std::move(redirects));
  EXPECT_EQ(future.Get(), ValidationStatus::kInvalidProtocol);
}

TEST_F(RemoteValidationTest, AllowHttpsRedirect) {
  base::test::TestFuture<ValidationStatus> future;
  auto validation = RemoteValidation::Create(
      url::Origin::Create(GURL("https://example.com")), "allowed.com",
      shared_url_loader_factory_, /*content_security_policies=*/{},
      /*log_use_counter_callback=*/base::DoNothing(), future.GetCallback());

  net::RedirectInfo redirect_info;
  redirect_info.new_url = GURL("https://target.com/.well-known/webauthn");
  redirect_info.status_code = 302;

  network::TestURLLoaderFactory::Redirects redirects;
  redirects.emplace_back(redirect_info, network::mojom::URLResponseHead::New());

  auto head = network::mojom::URLResponseHead::New();
  head->mime_type = "application/json";

  test_url_loader_factory_.AddResponse(
      GURL("https://allowed.com/.well-known/webauthn"), std::move(head),
      R"({"origins": ["https://example.com"]})",
      network::URLLoaderCompletionStatus(net::OK), std::move(redirects));
  EXPECT_EQ(future.Get(), ValidationStatus::kSuccess);
}

TEST_F(RemoteValidationTest, RejectNonHttpsRedirect_DeletesInCallback) {
  std::unique_ptr<RemoteValidation> validation;
  std::optional<ValidationStatus> status;
  base::RunLoop run_loop;
  validation = RemoteValidation::Create(
      url::Origin::Create(GURL("https://example.com")), "allowed.com",
      shared_url_loader_factory_, /*content_security_policies=*/{},
      /*log_use_counter_callback=*/base::DoNothing(),
      base::BindLambdaForTesting([&](ValidationStatus s) {
        status = s;
        validation.reset();
        run_loop.Quit();
      }));

  net::RedirectInfo redirect_info;
  redirect_info.new_url = GURL("http://insecure.com/.well-known/webauthn");
  redirect_info.status_code = 302;

  network::TestURLLoaderFactory::Redirects redirects;
  redirects.emplace_back(redirect_info, network::mojom::URLResponseHead::New());

  auto head = network::mojom::URLResponseHead::New();
  head->mime_type = "application/json";

  test_url_loader_factory_.AddResponse(
      GURL("https://allowed.com/.well-known/webauthn"), std::move(head),
      R"({"origins": ["https://example.com"]})",
      network::URLLoaderCompletionStatus(net::OK), std::move(redirects));
  run_loop.Run();

  EXPECT_EQ(status, ValidationStatus::kInvalidProtocol);
  EXPECT_EQ(validation, nullptr);
}

}  // namespace
}  // namespace webauthn
