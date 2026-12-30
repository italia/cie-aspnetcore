using CIE.AspNetCore.Authentication.Models;
using CIE.AspNetCore.Authentication.Tests.Infrastructure;
using Microsoft.AspNetCore.WebUtilities;
using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CIE.AspNetCore.Authentication.Tests.Handler;

/// <summary>The authentication handler in a hosted application: challenge, callback and sign out.</summary>
public class CieHandlerTests
{
    private static async Task<Dictionary<string, string>> LoginAsync(CieTestHost host, Action<ResponseValues> configure = null)
    {
        var challenge = await host.GetAsync("/login");
        var request = await CieTestHost.ReadSentMessageAsync(challenge);

        var response = await CieFlow.PostResponseAsync(host, "/signin-cie", request.RelayState, CieFlow.SignedResponse(host, request.Xml, configure));
        Assert.True(CieFlow.IsRedirect(response), $"Unexpected status {response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        Assert.Equal("/me", response.Headers.Location.OriginalString);

        var me = await host.GetAsync("/me");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        return JsonSerializer.Deserialize<Dictionary<string, string>>(await me.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(RequestMethod.Post)]
    [InlineData(RequestMethod.Redirect)]
    public async Task Login_creates_the_principal_from_the_response(RequestMethod method)
    {
        await using var host = await CieTestHost.StartAsync(method);

        var claims = await LoginAsync(host);

        Assert.Equal("Mario", claims["Name"]);
        Assert.Equal("Rossi", claims["FamilyName"]);
        Assert.Equal("RSSMRA80A01H501U", claims["FiscalNumber"]);
        Assert.Equal("1980-01-01", claims["DateOfBirth"]);
    }

    [Fact]
    public async Task State_cookie_is_not_readable_by_scripts()
    {
        await using var host = await CieTestHost.StartAsync();

        var challenge = await host.GetAsync("/login");

        var cookie = Assert.Single(challenge.Headers.GetValues("Set-Cookie"), c => c.StartsWith("Cie.Properties=", StringComparison.Ordinal));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=none", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Login_uses_the_configured_principal_name_claim()
    {
        await using var host = await CieTestHost.StartAsync(configure: o => o.PrincipalNameClaimType = CieClaimTypes.FiscalNumber);

        var claims = await LoginAsync(host);

        Assert.Equal("RSSMRA80A01H501U", claims[System.Security.Claims.ClaimTypes.NameIdentifier]);
    }

    [Fact]
    public async Task Metadata_of_the_identity_provider_is_cached_when_enabled()
    {
        await using var host = await CieTestHost.StartAsync(configure: o => o.CacheIdpMetadata = true);

        await LoginAsync(host);
        var downloaded = host.Metadata.Requests;
        await LoginAsync(host);

        Assert.Equal(1, downloaded);
        Assert.Equal(downloaded, host.Metadata.Requests);
    }

    [Fact]
    public async Task Metadata_of_the_identity_provider_cached_is_not_kept_longer_by_its_use()
    {
        await using var host = await CieTestHost.StartAsync(configure: o => o.CacheIdpMetadata = true);
        var url = host.Context.IdentityProvider.OrganizationUrlMetadata;
        var cache = (ConcurrentDictionary<string, (string Xml, DateTime RetrievedAtUtc)>)typeof(CieHandler)
            .GetField("metadataCache", BindingFlags.NonPublic | BindingFlags.Static)
            .GetValue(null);

        await LoginAsync(host);
        // The metadata were downloaded 23 hours ago: they are still valid, and a login uses them
        var retrievedAt = DateTime.UtcNow.AddHours(-23);
        cache[url] = (cache[url].Xml, retrievedAt);
        await LoginAsync(host);

        Assert.Equal(1, host.Metadata.Requests);
        Assert.Equal(retrievedAt, cache[url].RetrievedAtUtc);
    }

    private static T CacheField<T>(string name)
        => (T)typeof(CieHandler).GetField(name, BindingFlags.NonPublic | BindingFlags.Static).GetValue(null);

    private static ConcurrentDictionary<string, (string Xml, DateTime RetrievedAtUtc)> MetadataCache
        => CacheField<ConcurrentDictionary<string, (string Xml, DateTime RetrievedAtUtc)>>("metadataCache");

    private static ConcurrentDictionary<string, DateTime> RetryAfter
        => CacheField<ConcurrentDictionary<string, DateTime>>("metadataRetryAfterUtc");

    private static void Expire(string url)
        => MetadataCache[url] = (MetadataCache[url].Xml, DateTime.UtcNow.AddHours(-25));

    [Theory]
    [InlineData("unavailable")]
    [InlineData("html")]
    [InlineData("no signing certificate")]
    public async Task Previous_metadata_are_used_when_the_refresh_fails_and_the_refresh_is_retried_later(string failure)
    {
        await using var host = await CieTestHost.StartAsync(configure: o => o.CacheIdpMetadata = true);
        var url = host.Context.IdentityProvider.OrganizationUrlMetadata;
        await LoginAsync(host);
        var valid = host.Metadata.Xml;
        Expire(url);
        var previous = MetadataCache[url];

        switch (failure)
        {
            case "unavailable":
                host.Metadata.Status = HttpStatusCode.ServiceUnavailable;
                break;
            case "html":
                host.Metadata.Xml = "<html><body>maintenance</body></html>";
                break;
            default:
                host.Metadata.Xml = Regex.Replace(valid, @"<(\w+:)?KeyDescriptor[\s\S]*?</(\w+:)?KeyDescriptor>", string.Empty);
                Assert.NotEqual(valid, host.Metadata.Xml);
                break;
        }

        await LoginAsync(host);
        Assert.Equal(2, host.Metadata.Requests);
        Assert.Equal(previous, MetadataCache[url]);

        // No other attempt before the retry delay
        await LoginAsync(host);
        Assert.Equal(2, host.Metadata.Requests);

        host.Metadata.Status = HttpStatusCode.OK;
        host.Metadata.Xml = valid;
        RetryAfter[url] = DateTime.UtcNow.AddSeconds(-1);
        await LoginAsync(host);
        Assert.Equal(3, host.Metadata.Requests);
        Assert.True(MetadataCache[url].RetrievedAtUtc > previous.RetrievedAtUtc);
        Assert.False(RetryAfter.ContainsKey(url));
    }

    [Fact]
    public async Task Unreadable_metadata_are_not_cached()
    {
        await using var host = await CieTestHost.StartAsync(configure: o => o.CacheIdpMetadata = true);
        var url = host.Context.IdentityProvider.OrganizationUrlMetadata;
        var valid = host.Metadata.Xml;
        host.Metadata.Xml = "<html><body>maintenance</body></html>";

        await Assert.ThrowsAnyAsync<Exception>(() => LoginAsync(host));
        Assert.False(MetadataCache.ContainsKey(url));

        host.Metadata.Xml = valid;
        await LoginAsync(host);
        Assert.Equal(2, host.Metadata.Requests);
    }

    [Fact]
    public async Task Metadata_of_the_identity_provider_is_downloaded_every_time_when_the_cache_is_disabled()
    {
        await using var host = await CieTestHost.StartAsync();

        await LoginAsync(host);
        var downloaded = host.Metadata.Requests;
        await LoginAsync(host);

        Assert.True(host.Metadata.Requests > downloaded);
    }

    [Fact]
    public async Task Response_signed_with_a_key_that_is_not_in_the_metadata_is_rejected()
    {
        await using var host = await CieTestHost.StartAsync();
        var challenge = await host.GetAsync("/login");
        var request = await CieTestHost.ReadSentMessageAsync(challenge);
        var forged = SamlResponseBuilder.Sign(
            SamlResponseBuilder.Render(SamlResponseBuilder.DefaultBlocks(CieFlow.ValuesFor(host, request.Xml))),
            TestPki.Attacker, TestPki.Attacker);

        var failure = await Record.ExceptionAsync(async () => await CieFlow.PostResponseAsync(host, "/signin-cie", request.RelayState, forged));

        Assert.NotNull(failure);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Response_without_the_state_cookie_is_rejected()
    {
        await using var host = await CieTestHost.StartAsync();
        var challenge = await host.GetAsync("/login");
        var request = await CieTestHost.ReadSentMessageAsync(challenge);
        var response = CieFlow.SignedResponse(host, request.Xml);

        await using var other = await CieTestHost.StartAsync();
        var failure = await Record.ExceptionAsync(async () => await CieFlow.PostResponseAsync(other, "/signin-cie", request.RelayState, response));

        Assert.NotNull(failure);
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Response_for_another_request_is_rejected()
    {
        await using var host = await CieTestHost.StartAsync();
        var challenge = await host.GetAsync("/login");
        var request = await CieTestHost.ReadSentMessageAsync(challenge);

        var failure = await Record.ExceptionAsync(async () =>
            await CieFlow.PostResponseAsync(host, "/signin-cie", request.RelayState, CieFlow.SignedResponse(host, request.Xml, v => v.AuthnRequestId = "_another")));

        Assert.NotNull(failure);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Login_and_logout_with_the_post_binding()
    {
        await using var host = await CieTestHost.StartAsync();
        await LoginAsync(host);

        var logout = await host.GetAsync("/logout");
        var request = await CieTestHost.ReadSentMessageAsync(logout);
        Assert.True(request.IsPost);
        Assert.Equal("https://idp.test/slo", request.Url);
        Assert.Contains("LogoutRequest", request.Xml);

        var response = await CieFlow.PostResponseAsync(host, "/signout-cie", request.RelayState, CieFlow.SignedLogoutResponse(host, request.Xml));

        Assert.True(CieFlow.IsRedirect(response), await response.Content.ReadAsStringAsync());
        Assert.Equal("/bye", response.Headers.Location.OriginalString);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_signed_by_another_key_does_not_sign_the_user_out()
    {
        await using var host = await CieTestHost.StartAsync();
        await LoginAsync(host);
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        HttpResponseMessage response = null;
        var failure = await Record.ExceptionAsync(async () => response = await CieFlow.PostResponseAsync(host, "/signout-cie", request.RelayState,
            CieFlow.SignedLogoutResponse(host, request.Xml, signer: TestPki.Attacker)));

        // the forged response is rejected, either with an error or without redirecting
        Assert.True(failure is not null || !CieFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_for_another_request_does_not_sign_the_user_out()
    {
        await using var host = await CieTestHost.StartAsync();
        await LoginAsync(host);
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        HttpResponseMessage response = null;
        var failure = await Record.ExceptionAsync(async () => response = await CieFlow.PostResponseAsync(host, "/signout-cie", request.RelayState,
            CieFlow.SignedLogoutResponse(host, request.Xml, inResponseTo: "_another")));

        Assert.True(failure is not null || !CieFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_with_a_failure_status_does_not_sign_the_user_out()
    {
        await using var host = await CieTestHost.StartAsync();
        await LoginAsync(host);
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        HttpResponseMessage response = null;
        var failure = await Record.ExceptionAsync(async () => response = await CieFlow.PostResponseAsync(host, "/signout-cie", request.RelayState,
            CieFlow.SignedLogoutResponse(host, request.Xml, status: "urn:oasis:names:tc:SAML:2.0:status:Responder")));

        Assert.True(failure is not null || !CieFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_with_the_redirect_binding_sends_a_signed_request()
    {
        await using var host = await CieTestHost.StartAsync(RequestMethod.Redirect);
        await LoginAsync(host);

        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        Assert.False(request.IsPost);
        Assert.Equal("https://idp.test/slo-redirect", request.Url);
        Assert.NotNull(request.Signature);
        Assert.Equal("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", request.SigAlg);
    }

    [Theory]
    [InlineData("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "SHA256")]
    [InlineData("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "SHA384")]
    [InlineData("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "SHA512")]
    public async Task Logout_response_signed_in_the_query_signs_the_user_out(string algorithm, string hash)
    {
        await using var host = await CieTestHost.StartAsync(RequestMethod.Redirect);
        await LoginAsync(host);
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        var response = await host.GetAsync("/signout-cie?" + CieFlow.SignedLogoutQuery(host, request.RelayState, CieFlow.LogoutResponse(request.Xml),
            algorithm: algorithm, hash: new HashAlgorithmName(hash)));

        Assert.True(CieFlow.IsRedirect(response), await response.Content.ReadAsStringAsync());
        Assert.Equal("/bye", response.Headers.Location.OriginalString);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Logout_response_signed_inside_the_message_is_accepted_with_the_redirect_binding()
    {
        await using var host = await CieTestHost.StartAsync(RequestMethod.Redirect);
        await LoginAsync(host);
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));

        var response = await host.GetAsync($"/signout-cie?SAMLResponse={Uri.EscapeDataString(CieFlow.Compress(CieFlow.SignedLogoutResponse(host, request.Xml)))}&RelayState={Uri.EscapeDataString(request.RelayState)}");

        Assert.True(CieFlow.IsRedirect(response), await response.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    public static TheoryData<string> RejectedLogoutQueries() =>
    [
        "another key", "another request", "failure status", "another issuer", "SHA-1", "algorithm not allowed", "no signature", "no algorithm", "malformed signature",
        "message replaced", "relay state replaced", "algorithm replaced", "message repeated", "message repeated with another case",
        "signed query sent with the POST binding",
    ];

    [Theory]
    [MemberData(nameof(RejectedLogoutQueries))]
    public async Task Logout_response_without_a_valid_signature_in_the_query_does_not_sign_the_user_out(string scenario)
    {
        await using var host = await CieTestHost.StartAsync(RequestMethod.Redirect, configure: o =>
        {
            if (scenario == "algorithm not allowed")
            {
                o.SignatureValidation.AllowedSignatureAlgorithms = ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"];
            }
        });
        await LoginAsync(host);
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));
        var xml = CieFlow.LogoutResponse(request.Xml);
        var forged = "SAMLResponse=" + Uri.EscapeDataString(CieFlow.Compress(xml));
        // signed by the identity provider, but for another request
        var other = CieFlow.SignedLogoutQuery(host, request.RelayState, CieFlow.LogoutResponse(request.Xml, inResponseTo: "_another"));
        var signed = CieFlow.SignedLogoutQuery(host, request.RelayState, xml);

        var query = scenario switch
        {
            "another key" => CieFlow.SignedLogoutQuery(host, request.RelayState, xml, signer: TestPki.Attacker),
            "another request" => other,
            "failure status" => CieFlow.SignedLogoutQuery(host, request.RelayState, CieFlow.LogoutResponse(request.Xml, status: "urn:oasis:names:tc:SAML:2.0:status:Responder")),
            "another issuer" => CieFlow.SignedLogoutQuery(host, request.RelayState, xml.Replace(CieTestContext.IdpEntityId, "https://another-idp.test")),
            "SHA-1" => CieFlow.SignedLogoutQuery(host, request.RelayState, xml, algorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1", hash: HashAlgorithmName.SHA1),
            "algorithm not allowed" => CieFlow.SignedLogoutQuery(host, request.RelayState, xml, algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", hash: HashAlgorithmName.SHA512),
            "no signature" => signed[..signed.IndexOf("&Signature=", StringComparison.Ordinal)],
            "no algorithm" => Regex.Replace(signed, "&SigAlg=[^&]*", string.Empty),
            "malformed signature" => Regex.Replace(signed, "&Signature=.*", "&Signature=***"),
            "message replaced" => Regex.Replace(other, "SAMLResponse=[^&]*", forged),
            "relay state replaced" => Regex.Replace(signed, "&RelayState=[^&]*", "&RelayState=another"),
            "algorithm replaced" => signed.Replace("rsa-sha256", "rsa-sha512"),
            "message repeated" => forged + "&" + other,
            "message repeated with another case" => forged.Replace("SAMLResponse", "samlresponse") + "&" + other,
            _ => signed,
        };

        HttpResponseMessage response = null;
        var failure = await Record.ExceptionAsync(async () => response = scenario == "signed query sent with the POST binding"
            ? await CieFlow.PostResponseAsync(host, "/signout-cie?" + query, request.RelayState, xml)
            : await host.GetAsync("/signout-cie?" + query));

        Assert.True(failure is not null || !CieFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Callback_does_not_accept_the_response_sent_with_the_redirect_binding()
    {
        await using var host = await CieTestHost.StartAsync();
        var challenge = await host.GetAsync("/login");
        var request = await CieTestHost.ReadSentMessageAsync(challenge);
        var signed = CieFlow.SignedResponse(host, request.Xml);

        // the response of the CIE is delivered only with the POST binding
        var failure = await Record.ExceptionAsync(async () =>
            await host.GetAsync($"/signin-cie?SAMLResponse={Uri.EscapeDataString(CieFlow.Compress(signed))}&RelayState={Uri.EscapeDataString(request.RelayState)}"));

        Assert.NotNull(failure);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Callback_without_message_is_skipped_when_unrecognized_requests_are_allowed()
    {
        await using var host = await CieTestHost.StartAsync(configure: o => o.SkipUnrecognizedRequests = true);

        var response = await host.GetAsync("/signin-cie");

        // the request is passed to the next middleware: there is no endpoint for the callback path
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Theory]
    [InlineData("GET", "")]
    [InlineData("GET", "SAMLResponse=PGEvPg==")]
    [InlineData("GET", "RelayState=state")]
    [InlineData("POST", "")]
    [InlineData("POST", "RelayState=state")]
    [InlineData("POST", "SAMLResponse=")]
    [InlineData("GET", "SAMLResponse=&RelayState=state")]
    public async Task Logout_callback_without_message_is_skipped(string method, string parameters)
    {
        await using var host = await CieTestHost.StartAsync();
        await LoginAsync(host);

        var response = method == "GET"
            ? await host.GetAsync("/signout-cie?" + parameters)
            : await host.PostFormAsync("/signout-cie", QueryHelpers.ParseQuery(parameters).ToDictionary(p => p.Key, p => p.Value.ToString()));

        // the request is passed to the next middleware: there is no endpoint for the callback path
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Unsolicited_response_is_rejected_by_default()
    {
        await using var host = await CieTestHost.StartAsync();
        var challenge = await host.GetAsync("/login");
        var request = await CieTestHost.ReadSentMessageAsync(challenge);
        var response = CieFlow.SignedResponse(host, request.Xml);

        await using var other = await CieTestHost.StartAsync();
        var failure = await Record.ExceptionAsync(async () => await CieFlow.PostResponseAsync(other, "/signin-cie", string.Empty, response));

        Assert.NotNull(failure);
    }
}
