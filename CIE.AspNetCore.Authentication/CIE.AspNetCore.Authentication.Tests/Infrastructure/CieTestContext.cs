using CIE.AspNetCore.Authentication.Models;
using CIE.AspNetCore.Authentication.Saml;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace CIE.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>
/// The actors of a CIE authentication: the service provider under test, a test identity provider (with its metadata)
/// and the AuthnRequest.
/// </summary>
internal sealed class CieTestContext
{
    public const string SpEntityId = "https://sp.test/";
    public const string IdpEntityId = "https://idp.test/";
    public const string AssertionConsumerUrl = "https://sp.test/signin-cie";
    public const string IdpMetadataUrl = "https://idp.test/metadata";

    public X509Certificate2 SpCertificate { get; } = TestPki.Sp;
    public X509Certificate2 IdpCertificate { get; } = TestPki.Idp;

    public IdentityProvider IdentityProvider { get; }
    public AuthnRequestType Request { get; }
    public DateTimeOffset Now { get; } = DateTimeOffset.UtcNow;
    public Saml.IdP.EntityDescriptorType IdpMetadata { get; }

    public CieTestContext(int securityLevel = 3, X509Certificate2 idpSigningCertificate = null)
    {
        IdentityProvider = new IdentityProvider
        {
            Name = "TestIdp",
            OrganizationUrlMetadata = IdpMetadataUrl + "/" + Guid.NewGuid(),
            ProviderType = ProviderType.IdentityProvider,
            SingleSignOnServiceUrlPost = "https://idp.test/sso",
            SingleSignOnServiceUrlRedirect = "https://idp.test/sso-redirect",
            SingleSignOutServiceUrlPost = "https://idp.test/slo",
            SingleSignOutServiceUrlRedirect = "https://idp.test/slo-redirect",
        };

        IdpMetadata = ParseMetadata(IdpMetadataXml(idpSigningCertificate ?? IdpCertificate));

        Request = SamlHandler.GetAuthnRequest(
            Guid.NewGuid().ToString(),
            SpEntityId,
            0,
            0,
            SpCertificate,
            securityLevel,
            RequestMethod.Post,
            IdentityProvider);

        // the request has been issued a little while ago
        Request.IssueInstant = (Now - TimeSpan.FromSeconds(30)).UtcDateTime.ToString(SamlDefaultSettings.DateTimeFormat);
    }

    /// <summary>The metadata of the test identity provider, as served at its metadata address.</summary>
    public static string IdpMetadataXml(X509Certificate2 signingCertificate) => $"""
        <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IdpEntityId}">
          <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="true">
            <md:KeyDescriptor use="signing">
              <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{TestPki.Base64(signingCertificate)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
            </md:KeyDescriptor>
            <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/slo"/>
            <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/sso"/>
          </md:IDPSSODescriptor>
        </md:EntityDescriptor>
        """;

    public static Saml.IdP.EntityDescriptorType ParseMetadata(string xml)
    {
        var serializer = new System.Xml.Serialization.XmlSerializer(typeof(Saml.IdP.EntityDescriptorType));
        using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        return (Saml.IdP.EntityDescriptorType)serializer.Deserialize(reader);
    }

    public ResponseValues NewValues() => new()
    {
        AuthnRequestId = Request.ID,
        Issuer = IdpEntityId,
        NameIdNameQualifier = IdpEntityId,
        Audience = SpEntityId,
        AssertionConsumerUrl = AssertionConsumerUrl,
        IssueInstant = SamlResponseBuilder.Utc(Now),
        AuthnInstant = SamlResponseBuilder.Utc(Now),
        NotOnOrAfter = SamlResponseBuilder.Utc(Now.AddMinutes(5)),
        AuthnContextClassRef = "https://www.spid.gov.it/SpidL3",
        Attributes = new()
        {
            ["name"] = "Mario",
            ["familyName"] = "Rossi",
            ["fiscalNumber"] = "TINIT-RSSMRA80A01H501U",
            ["dateOfBirth"] = "1980-01-01",
        },
    };

    /// <summary>
    /// Runs the validation of the response like the authentication handler does (deserialization and validation).
    /// Returns null when the response is accepted, otherwise the exception that rejected it.
    /// </summary>
    public Exception Validate(string serializedResponse, SignatureValidationOptions options = null)
    {
        try
        {
            var response = SamlHandler.GetAuthnResponse(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(serializedResponse)));
            response.ValidateAuthnResponse(Request, IdpMetadata, serializedResponse, options);
            return null;
        }
        catch (Exception exception)
        {
            return exception;
        }
    }
}
