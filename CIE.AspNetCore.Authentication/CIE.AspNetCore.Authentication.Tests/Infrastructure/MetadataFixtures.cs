using CIE.AspNetCore.Authentication.Models;
using CIE.AspNetCore.Authentication.Models.ServiceProviders;

namespace CIE.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>The service providers of the CIE profiles, configured as the technical rules require.</summary>
internal static class MetadataFixtures
{
    public const string EntityId = "https://sp.test/";

    public static string XsdDirectory => Path.Combine(AppContext.BaseDirectory, "xsd");

    private static ServiceProviderStandard Standard(IContactPerson contact, string fileName)
    {
        var provider = new ServiceProviderStandard
        {
            FileName = fileName,
            Id = Guid.NewGuid(),
            EntityId = EntityId,
            Certificate = TestPki.Sp,
            OrganizationName = "Comune di Test",
            OrganizationDisplayName = "Comune di Test",
            OrganizationURL = "https://www.comunedit.est/",
            SingleLogoutServiceLocations =
            [
                new SingleLogoutService { ProtocolBinding = ProtocolBinding.POST, Location = "https://sp.test/signout-cie" },
                new SingleLogoutService { ProtocolBinding = ProtocolBinding.Redirect, Location = "https://sp.test/signout-cie-redirect" },
            ],
            AssertionConsumerServices =
            [
                new AssertionConsumerService { ProtocolBinding = ProtocolBinding.POST, Location = "https://sp.test/signin-cie", Index = 0, IsDefault = true },
                new AssertionConsumerService { ProtocolBinding = ProtocolBinding.POST, Location = "https://sp.test/signin-cie-1", Index = 1, IsDefault = false },
            ],
            AttributeConsumingServices =
            [
                new AttributeConsumingService
                {
                    Index = 0,
                    ServiceDescription = "Servizio di test",
                    ClaimTypes = [CieClaimTypes.Name, CieClaimTypes.FamilyName, CieClaimTypes.FiscalNumber, CieClaimTypes.DateOfBirth],
                },
                new AttributeConsumingService
                {
                    Index = 1,
                    ServiceNameUuid = "7a1d2f4c-1f0b-4c5e-9d7a-0b6f3a2e8c11",
                    ServiceDescription = "Servizio con UUID fisso",
                    ClaimTypes = [CieClaimTypes.Name, CieClaimTypes.FamilyName],
                },
            ],
            ContactPersons = [contact],
        };
        return provider;
    }

    public static ServiceProviderStandard Public(string fileName = "public.xml") => Standard(new PublicContactPerson
    {
        ContactType = Saml.SP.ContactTypeType.administrative,
        EmailAddress = ["protocollo@comunedit.est"],
        TelephoneNumber = ["+390123456789"],
        IPACode = "c_h501",
        IPACategory = "L6",
        Municipality = "H501",
        Province = "RM",
    }, fileName);

    public static ServiceProviderStandard Private(string fileName = "private.xml") => Standard(new PrivateContactPerson
    {
        ContactType = Saml.SP.ContactTypeType.administrative,
        EmailAddress = ["amministrazione@azienda.est"],
        TelephoneNumber = ["+390123456789"],
        VATNumber = "IT01234567890",
        FiscalCode = "01234567890",
        NACE2Codes = ["62.01"],
        Municipality = "H501",
        Province = "RM",
    }, fileName);
}
