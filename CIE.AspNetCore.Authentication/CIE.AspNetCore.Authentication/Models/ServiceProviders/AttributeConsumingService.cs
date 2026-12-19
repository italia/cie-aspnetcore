namespace CIE.AspNetCore.Authentication.Models.ServiceProviders
{
    public class AttributeConsumingService
    {
        public ushort Index { get; set; } = 0;
        /// <summary>
        /// Identifier of the attribute set, written as is in the metadata (e.g. "urn:uuid:" followed by a UUID v4).
        /// When it is not set, a new UUID is generated every time the metadata is serialized.
        /// </summary>
        public string ServiceName { get; set; }
        public string ServiceDescription { get; set; }
        public CieClaimTypes[] ClaimTypes { get; set; }
    }
}
