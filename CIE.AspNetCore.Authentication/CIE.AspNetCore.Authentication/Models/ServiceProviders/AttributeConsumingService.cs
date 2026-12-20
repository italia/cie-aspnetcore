namespace CIE.AspNetCore.Authentication.Models.ServiceProviders
{
    public class AttributeConsumingService
    {
        public ushort Index { get; set; } = 0;
        public string ServiceName { get; set; }
        /// <summary>
        /// Optional fixed UUID (without the "urn:uuid:" prefix) used as ServiceName in the metadata.
        /// If not set, a deterministic UUID derived from EntityId and Index is used.
        /// </summary>
        public string ServiceNameUuid { get; set; }
        public string ServiceDescription { get; set; }
        public CieClaimTypes[] ClaimTypes { get; set; }
    }
}
