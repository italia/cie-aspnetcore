using CIE.AspNetCore.Authentication.Helpers;
using CIE.AspNetCore.Authentication.Models;
using CIE.AspNetCore.Authentication.Tests.Infrastructure;
using Microsoft.Extensions.Configuration;
using System.Security.Cryptography.X509Certificates;

namespace CIE.AspNetCore.Authentication.Tests.Unit;

/// <summary>The binding of the "Cie" section of the configuration to the options.</summary>
public class ConfigurationTests : IDisposable
{
    private readonly string directory = Path.Combine(Path.GetTempPath(), "cie-tests-" + Guid.NewGuid());

    public ConfigurationTests() => Directory.CreateDirectory(directory);

    public void Dispose() => Directory.Delete(directory, true);

    private static IConfiguration Build(Dictionary<string, string> values)
        => new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private static byte[] Pfx(string password) => TestPki.Sp.Export(X509ContentType.Pfx, password);

    [Fact]
    public void Empty_configuration_uses_the_defaults()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build([]));

        Assert.False(options.AllowUnsolicitedLogins);
        Assert.True(options.SkipUnrecognizedRequests);
        Assert.False(options.CacheIdpMetadata);
        Assert.Equal(3, options.SecurityLevel);
        Assert.Equal(RequestMethod.Post, options.RequestMethod);
        Assert.Null(options.Certificate);
        Assert.True(options.SignatureValidation.EnforceSignatureReferenceBinding);
    }

    [Fact]
    public void Values_of_the_section_are_read()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Cie:EntityId"] = "https://sp.test/",
            ["Cie:AllowUnsolicitedLogins"] = "true",
            ["Cie:AssertionConsumerServiceIndex"] = "3",
            ["Cie:AttributeConsumingServiceIndex"] = "2",
            ["Cie:CallbackPath"] = "/cb",
            ["Cie:RemoteSignOutPath"] = "/so",
            ["Cie:SignOutScheme"] = "Cookies",
            ["Cie:UseTokenLifetime"] = "true",
            ["Cie:SkipUnrecognizedRequests"] = "false",
            ["Cie:CacheIdpMetadata"] = "true",
            ["Cie:SecurityLevel"] = "2",
            ["Cie:RequestMethod"] = "Redirect",
            ["Cie:SignatureValidation:EnforceSignatureReferenceBinding"] = "false",
            ["Cie:SignatureValidation:AllowedSignatureAlgorithms:0"] = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            ["Cie:SignatureValidation:AllowedDigestAlgorithms:0"] = "http://www.w3.org/2001/04/xmlenc#sha512",
            ["Cie:Provider:Name"] = "Test",
            ["Cie:Provider:OrganizationUrlMetadata"] = "https://idp.test/metadata",
            ["Cie:Provider:SingleSignOnServiceUrlPost"] = "https://idp.test/sso",
            ["Cie:Provider:SingleSignOutServiceUrlPost"] = "https://idp.test/slo",
            ["Cie:Provider:SingleSignOnServiceUrlRedirect"] = "https://idp.test/sso-r",
            ["Cie:Provider:SingleSignOutServiceUrlRedirect"] = "https://idp.test/slo-r",
            ["Cie:Provider:Type"] = "StagingProvider",
        }));

        Assert.Equal("https://sp.test/", options.EntityId);
        Assert.True(options.AllowUnsolicitedLogins);
        Assert.Equal((ushort)3, options.AssertionConsumerServiceIndex);
        Assert.Equal((ushort)2, options.AttributeConsumingServiceIndex);
        Assert.Equal("/cb", options.CallbackPath.Value);
        Assert.Equal("/so", options.RemoteSignOutPath.Value);
        Assert.Equal("Cookies", options.SignOutScheme);
        Assert.True(options.UseTokenLifetime);
        Assert.False(options.SkipUnrecognizedRequests);
        Assert.True(options.CacheIdpMetadata);
        Assert.Equal(2, options.SecurityLevel);
        Assert.Equal(RequestMethod.Redirect, options.RequestMethod);
        Assert.False(options.SignatureValidation.EnforceSignatureReferenceBinding);
        Assert.Equal(["http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"], options.SignatureValidation.AllowedSignatureAlgorithms);
        Assert.Equal(["http://www.w3.org/2001/04/xmlenc#sha512"], options.SignatureValidation.AllowedDigestAlgorithms);
        Assert.Equal("https://idp.test/metadata", options.IdentityProvider.OrganizationUrlMetadata);
        Assert.Equal("https://idp.test/sso", options.IdentityProvider.SingleSignOnServiceUrlPost);
        Assert.Equal("https://idp.test/slo-r", options.IdentityProvider.SingleSignOutServiceUrlRedirect);
        Assert.Equal(ProviderType.StagingProvider, options.IdentityProvider.ProviderType);
    }

    [Fact]
    public void Certificate_is_loaded_from_a_file()
    {
        var path = Path.Combine(directory, "sp.pfx");
        File.WriteAllBytes(path, Pfx("pwd"));

        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Cie:Certificate:Source"] = "File",
            ["Cie:Certificate:File:Path"] = path,
            ["Cie:Certificate:File:Password"] = "pwd",
        }));

        Assert.Equal(TestPki.Sp.Thumbprint, options.Certificate.Thumbprint);
    }

    [Fact]
    public void Certificate_is_loaded_from_a_raw_string()
    {
        var options = OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Cie:Certificate:Source"] = "Raw",
            ["Cie:Certificate:Raw:Certificate"] = Convert.ToBase64String(Pfx("pwd")),
            ["Cie:Certificate:Raw:Password"] = "pwd",
        }));

        Assert.Equal(TestPki.Sp.Thumbprint, options.Certificate.Thumbprint);
    }

    [Fact]
    public void Certificate_of_the_store_is_searched_with_the_configured_criteria()
    {
        // nothing is installed with this thumbprint: the search is performed and reports the missing certificate
        Assert.Throws<Exception>(() => OptionsHelper.CreateFromConfiguration(Build(new()
        {
            ["Cie:Certificate:Source"] = "Store",
            ["Cie:Certificate:Store:Location"] = "CurrentUser",
            ["Cie:Certificate:Store:Name"] = "My",
            ["Cie:Certificate:Store:FindType"] = "FindByThumbprint",
            ["Cie:Certificate:Store:FindValue"] = "1234567890123456789012345678901234567890",
            ["Cie:Certificate:Store:validOnly"] = "false",
        })));
    }

    [Fact]
    public void Options_load_the_configuration()
    {
        var options = new CieOptions();
        options.LoadFromConfiguration(Build(new()
        {
            ["Cie:EntityId"] = "https://sp.test/",
            ["Cie:CallbackPath"] = "/cb",
            ["Cie:SecurityLevel"] = "2",
            ["Cie:RequestMethod"] = "Redirect",
            ["Cie:Provider:OrganizationUrlMetadata"] = "https://idp.test/metadata",
        }));

        Assert.Equal("https://sp.test/", options.EntityId);
        Assert.Equal("/cb", options.CallbackPath.Value);
        Assert.Equal("/signout-cie", options.RemoteSignOutPath.Value); // not configured: the default is kept
        Assert.Equal(2, options.SecurityLevel);
        Assert.Equal(RequestMethod.Redirect, options.RequestMethod);
        Assert.Equal("https://idp.test/metadata", options.IdentityProvider.OrganizationUrlMetadata);
    }

    [Fact]
    public void Configuration_object_can_be_loaded_from_the_section()
    {
        var target = new CieConfiguration();

        OptionsHelper.LoadFromConfiguration(target, Build(new()
        {
            ["Cie:EntityId"] = "https://sp.test/",
            ["Cie:SkipUnrecognizedRequests"] = "false",
        }));

        Assert.Equal("https://sp.test/", target.EntityId);
        Assert.False(target.SkipUnrecognizedRequests);
    }

    [Fact]
    public void Default_options_follow_the_cie_conventions()
    {
        var options = new CieOptions();

        Assert.Equal("/signin-cie", options.CallbackPath.Value);
        Assert.Equal("/signout-cie", options.RemoteSignOutPath.Value);
        Assert.Equal("/metadata-cie", options.ServiceProvidersMetadataEndpointsBasePath.Value);
        Assert.Equal(CieClaimTypes.FiscalNumber, options.PrincipalNameClaimType);
        Assert.Empty(options.ServiceProviders);
    }
}
