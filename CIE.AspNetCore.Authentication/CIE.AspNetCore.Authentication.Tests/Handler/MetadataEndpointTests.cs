using CIE.AspNetCore.Authentication.Extensions;
using CIE.AspNetCore.Authentication.Models;
using CIE.AspNetCore.Authentication.Models.ServiceProviders;
using CIE.AspNetCore.Authentication.Tests.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using ServiceProvider = CIE.AspNetCore.Authentication.Models.ServiceProviders.ServiceProvider;

namespace CIE.AspNetCore.Authentication.Tests.Handler;

/// <summary>The endpoints that publish the metadata of the service providers.</summary>
public class MetadataEndpointTests
{
    private sealed class Factory : IServiceProvidersFactory
    {
        public static int Calls;

        public Task<List<ServiceProvider>> GetServiceProviders()
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(new List<ServiceProvider> { MetadataFixtures.Private("from-factory.xml") });
        }
    }

    private static Task<CieTestHost> Start(bool withFactory = false) => CieTestHost.StartAsync(
        configure: o => o.ServiceProviders.Add(MetadataFixtures.Public("sp.xml")),
        services: s => {
            if (withFactory) s.AddScoped<IServiceProvidersFactory, Factory>();
        },
        beforeCie: app => app.AddCieSPMetadataEndpoints());

    [Fact]
    public async Task Configured_service_provider_is_published_as_signed_xml()
    {
        await using var host = await Start();

        var response = await host.GetAsync("/metadata-cie/sp.xml");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith("application/xml", response.Content.Headers.ContentType.ToString());
        var checker = new SpidMetadataChecker(await response.Content.ReadAsStringAsync());
        checker.ProfileCieSpPublic(MetadataFixtures.XsdDirectory);
        Assert.True(checker.Report.IsCompliant, checker.Report.ToString());
    }

    [Fact]
    public async Task Path_is_case_insensitive()
    {
        await using var host = await Start();

        var response = await host.GetAsync("/METADATA-CIE/SP.XML");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Unknown_metadata_is_not_found()
    {
        await using var host = await Start();

        var response = await host.GetAsync("/metadata-cie/other.xml");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Service_providers_of_the_factory_are_published()
    {
        await using var host = await Start(withFactory: true);

        var response = await host.GetAsync("/metadata-cie/from-factory.xml");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var checker = new SpidMetadataChecker(await response.Content.ReadAsStringAsync());
        checker.ProfileCieSpPrivate(MetadataFixtures.XsdDirectory);
        Assert.True(checker.Report.IsCompliant, checker.Report.ToString());
    }

    [Fact]
    public async Task Factory_is_not_called_for_the_other_requests()
    {
        await using var host = await Start(withFactory: true);
        var before = Factory.Calls;

        await host.GetAsync("/me");
        await host.GetAsync("/bye");

        Assert.Equal(before, Factory.Calls);
    }

    [Fact]
    public async Task Factory_providers_do_not_accumulate_in_the_options()
    {
        await using var host = await Start(withFactory: true);

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await host.GetAsync("/metadata-cie/from-factory.xml")).StatusCode);
        }

        var options = host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<CieOptions>>().Get(CieDefaults.AuthenticationScheme);
        Assert.Single(options.ServiceProviders);
    }
}
