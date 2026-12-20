using CIE.AspNetCore.Authentication.Helpers;
using CIE.AspNetCore.Authentication.Saml;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml;

namespace CIE.AspNetCore.Authentication.Models.ServiceProviders
{
    public sealed class ServiceProviderStandard : ServiceProvider
    {
        public string EntityId { get; set; }

        public override (string result, string contentType) Serialize()
        {
            Saml.SP.EntityDescriptorType metadata = new Saml.SP.EntityDescriptorType()
            {
                entityID = EntityId,
                ID = $"_{Id}",
                SPSSODescriptor = new Saml.SP.SPSSODescriptorType()
                {
                    KeyDescriptor = new Saml.SP.KeyDescriptorType[]{
                            new Saml.SP.KeyDescriptorType(){
                                use = Saml.SP.KeyTypes.signing,
                                KeyInfo = new Saml.SP.KeyInfoType
                                {
                                    ItemsElementName = new Saml.SP.ItemsChoiceType2[]{ Saml.SP.ItemsChoiceType2.X509Data },
                                    Items = new Saml.SP.X509DataType[]{
                                        new Saml.SP.X509DataType{
                                            ItemsElementName = new Saml.SP.ItemsChoiceType[]{ Saml.SP.ItemsChoiceType.X509Certificate },
                                            Items = new object[]{ Certificate.ExportPublicKey() }
                                        }
                                    }
                                }
                            },
                            new Saml.SP.KeyDescriptorType(){
                                use = Saml.SP.KeyTypes.encryption,
                                KeyInfo = new Saml.SP.KeyInfoType
                                {
                                    ItemsElementName = new Saml.SP.ItemsChoiceType2[]{ Saml.SP.ItemsChoiceType2.X509Data },
                                    Items = new Saml.SP.X509DataType[]{
                                        new Saml.SP.X509DataType{
                                            ItemsElementName = new Saml.SP.ItemsChoiceType[]{ Saml.SP.ItemsChoiceType.X509Certificate },
                                            Items = new object[]{ Certificate.ExportPublicKey() }
                                        }
                                    }
                                }
                            }
                        },
                    AuthnRequestsSigned = true,
                    WantAssertionsSigned = true,
                    protocolSupportEnumeration = new string[] { SamlConst.Saml2pProtocol },
                    SingleLogoutService = SingleLogoutServiceLocations.Select(s => new Saml.SP.SingleLogoutServiceType()
                    {
                        Binding = s.ProtocolBinding == ProtocolBinding.POST ? Saml.SP.SingleLogoutServiceBindingType.urnoasisnamestcSAML20bindingsHTTPPOST : Saml.SP.SingleLogoutServiceBindingType.urnoasisnamestcSAML20bindingsHTTPRedirect,
                        Location = s.Location
                    }).ToArray(),
                    NameIDFormat = SamlConst.NameIDPolicyFormat,
                    AssertionConsumerService = AssertionConsumerServices.Select(s => new Saml.SP.AssertionConsumerServiceType()
                    {
                        Binding = s.ProtocolBinding == ProtocolBinding.POST ? SamlConst.ProtocolBindingPOST : SamlConst.ProtocolBindingRedirect,
                        Location = s.Location,
                        index = s.Index,
                        isDefault = s.IsDefault,
                        isDefaultSpecified = true
                    }).ToArray(),
                    AttributeConsumingService = AttributeConsumingServices.Select(s => new Saml.SP.AttributeConsumingServiceType()
                    {
                        index = s.Index,
                        ServiceName = new Saml.SP.UUID[] { new Saml.SP.UUID() { lang = Language, Value = "urn:uuid:" + GetServiceNameUuid(s) } },
                        ServiceDescription = new Saml.SP.localizedNameType[] { new Saml.SP.localizedNameType() { lang = Language, Value = s.ServiceDescription } },
                        RequestedAttribute = s.ClaimTypes.Select(c => new Saml.SP.RequestedAttributeType()
                        {
                            NameFormat = SamlConst.RequestedAttributeNameFormat,
                            Name = c.GetSamlAttributeName()
                        }).ToArray()
                    }).ToArray(),
                },
                Organization = new Saml.SP.OrganizationType()
                {
                    OrganizationDisplayName = new Saml.SP.localizedNameType[] { new Saml.SP.localizedNameType { lang = Language, Value = OrganizationDisplayName } },
                    OrganizationName = new Saml.SP.localizedNameType[] { new Saml.SP.localizedNameType { lang = Language, Value = OrganizationName } },
                    OrganizationURL = new Saml.SP.localizedURIType[] { new Saml.SP.localizedURIType { lang = Language, Value = OrganizationURL } },
                },
                ContactPerson = ContactPersons.Select(s => CheckContactAndGetIt(s)).ToArray()
            };

            var result = SamlHandler.SignSerializedMetadata(SamlHandler.SerializeMetadata(metadata), Certificate, metadata.ID);

            return (result, "application/xml; charset=UTF-8");
        }

        /// <summary>
        /// Returns the UUID used as ServiceName of the AttributeConsumingService. It is the explicitly configured
        /// value, if any, otherwise a deterministic (RFC 4122 v5) UUID derived from EntityId and Index, so that the
        /// generated metadata is stable across requests and restarts.
        /// </summary>
        private string GetServiceNameUuid(AttributeConsumingService service)
        {
            if (!string.IsNullOrWhiteSpace(service.ServiceNameUuid))
            {
                var value = service.ServiceNameUuid.Trim();
                if (value.StartsWith("urn:uuid:", StringComparison.OrdinalIgnoreCase))
                    value = value.Substring("urn:uuid:".Length);
                if (!Guid.TryParse(value, out var parsed))
                    throw new Exception($"AttributeConsumingService.ServiceNameUuid '{service.ServiceNameUuid}' is not a valid UUID");
                return parsed.ToString();
            }

            var namespaceBytes = new byte[] { 0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8 }; // RFC 4122 URL namespace
            var nameBytes = System.Text.Encoding.UTF8.GetBytes($"{EntityId}#{service.Index}");
            var data = new byte[namespaceBytes.Length + nameBytes.Length];
            namespaceBytes.CopyTo(data, 0);
            nameBytes.CopyTo(data, namespaceBytes.Length);
            var hash = System.Security.Cryptography.SHA1.HashData(data);
            var b = new byte[16];
            Array.Copy(hash, b, 16);
            b[6] = (byte)((b[6] & 0x0F) | 0x50);
            b[8] = (byte)((b[8] & 0x3F) | 0x80);
            var hex = Convert.ToHexString(b).ToLowerInvariant();
            return $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}";
        }

        private Saml.SP.ContactType CheckContactAndGetIt(IContactPerson c)
        {
            (var res, var errmsg) = c.Validate();

            if (!res)
                throw new Exception(errmsg);

            return c.GetContactForXml(this);
        }
    }
}
