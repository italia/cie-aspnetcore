using CIE.AspNetCore.Authentication.Helpers;
using CIE.AspNetCore.Authentication.Tests.Infrastructure;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Xml;

namespace CIE.AspNetCore.Authentication.Tests.Unit;

/// <summary>
/// The messages received from the browser are processed before their signature is verified: they must not be able to
/// consume an unreasonable amount of resources, nor to be accepted without a signature.
/// </summary>
public class HostileMessageTests
{
    private const string Namespaces = "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";

    private static string FakeSignature(string id) =>
        "<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>" +
        $"<ds:Reference URI=\"#{id}\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>";

    [Fact]
    public void Many_signatures_are_rejected_quickly()
    {
        var assertions = string.Concat(Enumerable.Range(0, 4000).Select(i => $"<saml:Assertion ID=\"_{i}\">{FakeSignature("_" + i)}</saml:Assertion>"));
        var document = XmlHelpers.LoadXmlSecure($"<samlp:Response {Namespaces} ID=\"_r\">{assertions}</samlp:Response>");
        var metadata = new CieTestContext().IdpMetadata;
        var stopwatch = Stopwatch.StartNew();

        Assert.False(XmlHelpers.VerifySignature(document, metadata));

        // well under a second when the time grows linearly, more than ten seconds when it grows quadratically
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"Verification took {stopwatch.Elapsed}");
    }

    [Fact]
    public void Post_message_with_the_maximum_size_is_accepted()
    {
        var message = new string('A', CieHandler.MaxMessageSize);

        Assert.Equal(message, CieHandler.DecodePostMessage(Convert.ToBase64String(Encoding.UTF8.GetBytes(message))));
    }

    [Fact]
    public void Post_message_over_the_maximum_size_is_rejected()
    {
        var message = Convert.ToBase64String(new byte[CieHandler.MaxMessageSize + 1]);

        Assert.Throws<InvalidDataException>(() => CieHandler.DecodePostMessage(message));
    }

    [Fact]
    public async Task Unsigned_logout_response_with_a_signed_assertion_does_not_sign_the_user_out()
    {
        await using var host = await CieTestHost.StartAsync();
        var login = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/login"));
        var signedResponse = CieFlow.SignedResponse(host, login.Xml);
        await CieFlow.PostResponseAsync(host, "/signin-cie", login.RelayState, signedResponse);
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);

        // a genuine signed assertion, moved inside a forged response that is not signed
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(signedResponse);
        var assertion = document.GetElementsByTagName("Assertion", "urn:oasis:names:tc:SAML:2.0:assertion")[0].OuterXml;
        var request = await CieTestHost.ReadSentMessageAsync(await host.GetAsync("/logout"));
        var forged = $"<samlp:LogoutResponse {Namespaces} ID=\"_forged\" Version=\"2.0\" InResponseTo=\"{CieFlow.Attribute(request.Xml, "ID")}\">" +
            $"<saml:Issuer>{CieTestContext.IdpEntityId}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>{assertion}</samlp:LogoutResponse>";

        HttpResponseMessage response = null;
        var failure = await Record.ExceptionAsync(async () => response = await CieFlow.PostResponseAsync(host, "/signout-cie", request.RelayState, forged));

        Assert.True(failure is not null || !CieFlow.IsRedirect(response));
        Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/me")).StatusCode);
    }
}
