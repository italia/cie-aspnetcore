using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace CIE.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>The messages of the identity provider, built on the requests that the service provider really sent.</summary>
internal static class CieFlow
{
    public static string Attribute(string xml, string name) => XDocument.Parse(xml).Root.Attribute(name)?.Value;

    /// <summary>The values of a response to the request.</summary>
    public static ResponseValues ValuesFor(CieTestHost host, string requestXml)
    {
        var context = host.Context;
        var values = context.NewValues();
        // the identity provider answers after the request has been issued (the user has to authenticate: at least a second)
        var now = DateTimeOffset.UtcNow.AddSeconds(1);
        values.IssueInstant = SamlResponseBuilder.Utc(now);
        values.AuthnInstant = SamlResponseBuilder.Utc(now);
        values.NotBefore = SamlResponseBuilder.Utc(now.AddSeconds(-5));
        values.NotOnOrAfter = SamlResponseBuilder.Utc(now.AddMinutes(5));
        values.AuthnRequestId = Attribute(requestXml, "ID");
        values.AssertionConsumerUrl = Attribute(requestXml, "AssertionConsumerServiceURL") ?? CieTestContext.AssertionConsumerUrl;
        return values;
    }

    public static string SignedResponse(CieTestHost host, string requestXml, Action<ResponseValues> configure = null)
    {
        var values = ValuesFor(host, requestXml);
        configure?.Invoke(values);
        var xml = SamlResponseBuilder.Render(SamlResponseBuilder.DefaultBlocks(values));
        return SamlResponseBuilder.Sign(xml, host.Context.IdpCertificate, host.Context.IdpCertificate);
    }

    public static string SignedLogoutResponse(CieTestHost host, string requestXml, string status = "urn:oasis:names:tc:SAML:2.0:status:Success", System.Security.Cryptography.X509Certificates.X509Certificate2 signer = null, string inResponseTo = null)
    {
        var now = SamlResponseBuilder.Utc(DateTimeOffset.UtcNow);
        var xml = $"""
            <samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{Guid.NewGuid()}" Version="2.0" IssueInstant="{now}" Destination="https://sp.test/signout-cie" InResponseTo="{inResponseTo ?? Attribute(requestXml, "ID")}">
              <saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity" NameQualifier="{CieTestContext.IdpEntityId}">{CieTestContext.IdpEntityId}</saml:Issuer>
              <!--SIGNATURE-RESPONSE-->
              <samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>
            </samlp:LogoutResponse>
            """;
        return SamlResponseBuilder.Sign(xml, signer ?? host.Context.IdpCertificate, null);
    }

    public static Task<HttpResponseMessage> PostResponseAsync(CieTestHost host, string path, string relayState, string signedResponse)
        => host.PostFormAsync(path, new Dictionary<string, string>
        {
            ["SAMLResponse"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(signedResponse)),
            ["RelayState"] = relayState,
        });

    public static string Compress(string xml)
    {
        using var output = new MemoryStream();
        using (var deflate = new System.IO.Compression.DeflateStream(output, System.IO.Compression.CompressionMode.Compress))
        {
            deflate.Write(Encoding.UTF8.GetBytes(xml));
        }
        return Convert.ToBase64String(output.ToArray());
    }

    public static bool IsRedirect(HttpResponseMessage response) => response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found;

    public static string RemoveWhitespace(string value) => Regex.Replace(value, @"\s+", string.Empty);
}
