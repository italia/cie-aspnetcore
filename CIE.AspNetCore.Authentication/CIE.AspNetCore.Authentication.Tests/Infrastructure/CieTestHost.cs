using CIE.AspNetCore.Authentication.Extensions;
using CIE.AspNetCore.Authentication.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CIE.AspNetCore.Authentication.Tests.Infrastructure;

/// <summary>An HTTP handler that serves the metadata of the identity provider.</summary>
internal sealed class FakeMetadataHandler : HttpMessageHandler
{
    public int Requests { get; private set; }
    public string Xml { get; set; }
    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests++;
        return Task.FromResult(new HttpResponseMessage(Status) { Content = new StringContent(Xml ?? string.Empty, Encoding.UTF8, "application/xml") });
    }
}

/// <summary>
/// An ASP.NET Core application that uses the SPID handler, hosted in memory: the requests follow the same path they follow in
/// production (challenge, redirect to the identity provider, response on the callback path, sign out).
/// </summary>
internal sealed class CieTestHost : IAsyncDisposable
{
    public const string Origin = "https://sp.test";

    private readonly IHost host;
    private readonly Dictionary<string, string> cookies = [];

    public CieTestContext Context { get; }
    public FakeMetadataHandler Metadata { get; }
    public HttpClient Client { get; }
    public IServiceProvider Services => host.Services;

    private CieTestHost(IHost host, CieTestContext context, FakeMetadataHandler metadata)
    {
        this.host = host;
        Metadata = metadata;
        Context = context;
        Client = host.GetTestClient();
        Client.BaseAddress = new Uri(Origin);
    }

    public static async Task<CieTestHost> StartAsync(
        RequestMethod method = RequestMethod.Post,
        Action<CieOptions> configure = null,
        Action<IServiceCollection> services = null,
        Action<IApplicationBuilder> beforeCie = null,
        Action<CieTestContext> customize = null)
    {
        var context = new CieTestContext();
        customize?.Invoke(context);
        var metadata = new FakeMetadataHandler { Xml = CieTestContext.IdpMetadataXml(context.IdpCertificate) };

        var host = await new HostBuilder()
            .ConfigureWebHost(web => {
                web.UseTestServer();
                web.ConfigureServices(s => {
                    s.AddAuthentication(o => {
                        o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                        o.DefaultChallengeScheme = CieDefaults.AuthenticationScheme;
                    })
                    .AddCookie()
                    .AddCie(o => {
                        o.EntityId = CieTestContext.SpEntityId;
                        o.Certificate = context.SpCertificate;
                        o.SecurityLevel = 3;
                        o.RequestMethod = method;
                        o.AssertionConsumerServiceIndex = 0;
                        o.AttributeConsumingServiceIndex = 0;
                        o.CacheIdpMetadata = false;
                        o.IdentityProvider = context.IdentityProvider;
                        o.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                        o.BackchannelHttpHandler = metadata;
                        configure?.Invoke(o);
                    });
                    s.AddRouting();
                    s.AddAuthorization();
                    services?.Invoke(s);
                });
                web.Configure(app => {
                    app.UseRouting();
                    beforeCie?.Invoke(app);
                    app.UseAuthentication();
                    app.UseAuthorization();
                    app.UseEndpoints(endpoints => {
                        endpoints.MapGet("/login", async http => {
                            await http.ChallengeAsync(CieDefaults.AuthenticationScheme, new AuthenticationProperties { RedirectUri = "/me" });
                        });
                        endpoints.MapGet("/logout", async http => {
                            await http.SignOutAsync(CieDefaults.AuthenticationScheme, new AuthenticationProperties { RedirectUri = "/bye" });
                        });
                        endpoints.MapGet("/me", async http => {
                            var result = await http.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                            if (!result.Succeeded)
                            {
                                http.Response.StatusCode = StatusCodes.Status401Unauthorized;
                                return;
                            }
                            var claims = result.Principal.Claims.ToDictionary(c => c.Type, c => c.Value, StringComparer.Ordinal);
                            await http.Response.WriteAsync(JsonSerializer.Serialize(claims));
                        });
                        endpoints.MapGet("/bye", http => http.Response.WriteAsync("bye"));
                    });
                });
            })
            .StartAsync();

        return new CieTestHost(host, context, metadata);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await host.StopAsync();
        host.Dispose();
    }

    /// <summary>Sends the request carrying the cookies the application has set, and keeps the ones it sets.</summary>
    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request)
    {
        if (cookies.Count > 0)
        {
            request.Headers.TryAddWithoutValidation("Cookie", string.Join("; ", cookies.Select(c => $"{c.Key}={c.Value}")));
        }

        var response = await Client.SendAsync(request);
        if (response.Headers.TryGetValues("Set-Cookie", out var values))
        {
            foreach (var value in values)
            {
                var pair = value.Split(';')[0];
                var index = pair.IndexOf('=');
                var name = pair[..index];
                var cookieValue = pair[(index + 1)..];
                if (string.IsNullOrEmpty(cookieValue) || value.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
                {
                    cookies.Remove(name);
                }
                else
                {
                    cookies[name] = cookieValue;
                }
            }
        }
        return response;
    }

    public Task<HttpResponseMessage> GetAsync(string url) => SendAsync(new HttpRequestMessage(HttpMethod.Get, url));

    public Task<HttpResponseMessage> PostFormAsync(string url, IDictionary<string, string> form)
        => SendAsync(new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) });

    /// <summary>The message that the service provider sends to the identity provider, as the browser would receive it.</summary>
    public sealed record SentMessage(string Xml, string RelayState, string Url, bool IsPost, string RawQuery, string SigAlg, string Signature);

    /// <summary>Reads the auto-submitting form (POST binding) or the redirect (Redirect binding) of the response.</summary>
    public static async Task<SentMessage> ReadSentMessageAsync(HttpResponseMessage response, string parameter = "SAMLRequest")
    {
        if (response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.MovedPermanently)
        {
            var location = response.Headers.Location;
            var query = System.Web.HttpUtility.ParseQueryString(location.Query);
            var compressed = Convert.FromBase64String(query[parameter]);
            using var input = new MemoryStream(compressed);
            using var deflate = new System.IO.Compression.DeflateStream(input, System.IO.Compression.CompressionMode.Decompress);
            using var reader = new StreamReader(deflate, Encoding.UTF8);
            return new SentMessage(reader.ReadToEnd(), query["RelayState"], location.GetLeftPart(UriPartial.Path), false, location.Query.TrimStart('?'), query["SigAlg"], query["Signature"]);
        }

        var html = await response.Content.ReadAsStringAsync();
        var action = Regex.Match(html, "action=\"([^\"]+)\"").Groups[1].Value;
        var saml = Regex.Match(html, $"name=\"{parameter}\" value=\"([^\"]+)\"").Groups[1].Value;
        var relay = Regex.Match(html, "name=\"RelayState\" value=\"([^\"]+)\"").Groups[1].Value;
        return new SentMessage(Encoding.UTF8.GetString(Convert.FromBase64String(saml)), relay, action, true, null, null, null);
    }

    public ClaimsPrincipal ParseClaims(string json)
    {
        var claims = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
        return new ClaimsPrincipal(new ClaimsIdentity(claims.Select(c => new Claim(c.Key, c.Value)), "test"));
    }
}
