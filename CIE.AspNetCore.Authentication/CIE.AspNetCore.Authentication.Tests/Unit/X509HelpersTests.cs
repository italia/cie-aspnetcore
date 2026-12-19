using CIE.AspNetCore.Authentication.Helpers;
using CIE.AspNetCore.Authentication.Tests.Infrastructure;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CIE.AspNetCore.Authentication.Tests.Unit;

public class X509HelpersTests
{
    [Fact]
    public void Signature_of_a_payload_can_be_verified_with_the_public_key()
    {
        var signature = "SAMLRequest=abc&RelayState=1".CreateSignature(TestPki.Sp);

        using var rsa = TestPki.Sp.GetRSAPublicKey();
        Assert.True(rsa.VerifyData(Encoding.UTF8.GetBytes("SAMLRequest=abc&RelayState=1"), Convert.FromBase64String(signature), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void Public_key_export_does_not_contain_the_private_key()
    {
        var exported = TestPki.Sp.ExportPublicKey();

        using var loaded = X509Helpers.LoadCertificate(exported);
        Assert.False(loaded.HasPrivateKey);
        Assert.Equal(TestPki.Sp.Thumbprint, loaded.Thumbprint);
    }

    [Fact]
    public void Certificate_can_be_loaded_from_file_and_from_string()
    {
        var pfx = TestPki.Sp.Export(X509ContentType.Pfx, "pwd");
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, pfx);

            Assert.Equal(TestPki.Sp.Thumbprint, X509Helpers.GetCertificateFromFile(path, "pwd").Thumbprint);
            Assert.Equal(TestPki.Sp.Thumbprint, X509Helpers.GetCertificateFromStrings(Convert.ToBase64String(pfx), "pwd").Thumbprint);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(null, "pwd")]
    [InlineData("  ", "pwd")]
    [InlineData("file.pfx", null)]
    [InlineData("file.pfx", " ")]
    public void File_arguments_are_validated(string path, string password)
    {
        Assert.Throws<Exception>(() => X509Helpers.GetCertificateFromFile(path, password));
    }

    [Theory]
    [InlineData(null, "pwd")]
    [InlineData("AAAA", "")]
    public void String_arguments_are_validated(string raw, string password)
    {
        Assert.Throws<Exception>(() => X509Helpers.GetCertificateFromStrings(raw, password));
    }

    [Fact]
    public void Store_search_requires_a_value_and_reports_missing_certificates()
    {
        Assert.Throws<Exception>(() => X509Helpers.GetCertificateFromStore(StoreLocation.CurrentUser, StoreName.My, X509FindType.FindByThumbprint, "", false));
        Assert.Throws<Exception>(() => X509Helpers.GetCertificateFromStore(StoreLocation.CurrentUser, StoreName.My, X509FindType.FindByThumbprint, "1234567890123456789012345678901234567890", false));
    }
}
