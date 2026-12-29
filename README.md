# AspNetCore Remote Authenticator for CIE3.0
This is a custom implementation of an AspNetCore RemoteAuthenticationHandler for CIE3.0 (a.k.a. the Italian 'Carta d'Identità Elettronica').
Since it's an Italian-only thing, there's no point in struggling with an english README, just italian from now on.

Lo scopo di questo progetto è quello di fornire uno strumento semplice ed immediato per integrare, in una WebApp sviluppata con AspNetCore MVC, i servizi di autenticazione di CIE3.0, automatizzando i flussi di login/logout, la gestione del protocollo SAML, la security e semplificando le attività di sviluppo e markup.

# Integrazione

**Requisiti**: .NET 8, 9, 10 o 11 (`net8.0`, `net9.0`, `net10.0`, `net11.0`), ASP.NET Core. Per le versioni di .NET non più supportate usare la 2.x (vedi [Upgrade](#upgrade-dalla-versione-2x-alla-3x)).

La libreria viene distribuita sotto forma di pacchetto NuGet, installabile tramite il comando

`dotnet add package CIE.AspNetCore.Authentication`

(oppure, da Package Manager Console, `Install-Package CIE.AspNetCore.Authentication`).

A questo punto è sufficiente, all'interno dello `Startup.cs`, aggiungere le seguenti righe:

```csharp
public void ConfigureServices(IServiceCollection services)
{
    services.AddControllersWithViews();
    services
        .AddAuthentication(o => {
            o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultChallengeScheme = CieDefaults.AuthenticationScheme;
        })
        .AddCie(o => {
            o.LoadFromConfiguration(Configuration);
        })
        .AddCookie();
}

public void Configure(IApplicationBuilder app)
{
    // ...
    app.UseRouting();
    app.UseAuthentication();   // obbligatorio, prima di UseAuthorization
    app.UseAuthorization();

    app.AddCieSPMetadataEndpoints();   // espone i metadata dei Service Provider (vedi la sezione dedicata)

    app.UseEndpoints(endpoints => endpoints.MapDefaultControllerRoute());
}
```

Con il modello di hosting minimale (`Program.cs`) le stesse chiamate si scrivono su `builder.Services` e su `app`:

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
builder.Services
    .AddAuthentication(o => {
        o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.DefaultChallengeScheme = CieDefaults.AuthenticationScheme;
    })
    .AddCie(o => o.LoadFromConfiguration(builder.Configuration))
    .AddCookie();

var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.AddCieSPMetadataEndpoints();
app.MapDefaultControllerRoute();
app.Run();
```

Se non servono opzioni aggiuntive è disponibile anche l'overload `.AddCie(Configuration)`, che equivale a `.AddCie(o => o.LoadFromConfiguration(Configuration))`.

In questo modo vengono aggiunti i middleware necessari per la gestione delle richieste/risposte di login/logout da/verso l'identityProvider di CIE3.0.

Nella libreria è inclusa anche l'implementazione di un TagHelper per la renderizzazione (conforme alle specifiche) del pulsante "Entra con CIE".
Per renderizzare il pulsante è sufficiente aggiungere il seguente codice alla View Razor dove lo si desidera posizionare:

```razor
@using CIE.AspNetCore.Authentication
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
@addTagHelper *, CIE.AspNetCore.Authentication
@{
	ViewData["Title"] = "Home Page";
}
<div class="text-center">
	<h1 class="display-4">Welcome</h1>
	<cie-button challenge-url="/home/login" size="Medium" class="text-left"></cie-button>
</div>
```

Il TagHelper `cie-button` si occuperà di generare automaticamente il codice HTML necessario per la renderizzazione del pulsante. 
Un esempio completo di webapp AspNetCore MVC che fa uso di questa libreria è presente all'interno di questo repository sotto la cartella `CIE.AspNetCore.Authentication/CIE.AspNetCore.WebApp`. Per utilizzarla è sufficiente configurare in `appsettings.json` i parametri `AssertionConsumerServiceIndex`, `AttributeConsumingServiceIndex`, `EntityId` e `Certificate` con quelli relativi al proprio metadata di test, e lanciare la webapp.

# Configurazione
E' possibile configurare la libreria leggendo le impostazioni da Configurazione, tramite il comando

```csharp
o.LoadFromConfiguration(Configuration);
```

In particolare è possibile aggiungere alla configurazione una sezione 'Cie' che ha il seguente formato

```json
  "Cie": {
    "Provider": {
      "Name": "CIE Test/PreProduzione",
      "OrganizationName": "CIE Test/PreProduzione",
      "OrganizationDisplayName": "CIE Test/PreProduzione",
      "OrganizationUrlMetadata": "https://preproduzione.idserver.servizicie.interno.gov.it/idp/shibboleth?Metadata",
      "OrganizationUrl": "https://www.interno.gov.it/it",
      "OrganizationLogoUrl": "",
      "SingleSignOnServiceUrlPost": "https://preproduzione.idserver.servizicie.interno.gov.it/idp/profile/SAML2/POST/SSO",
      "SingleSignOutServiceUrlPost": "https://preproduzione.idserver.servizicie.interno.gov.it/idp/profile/SAML2/POST/SLO",
      "SingleSignOnServiceUrlRedirect": "https://preproduzione.idserver.servizicie.interno.gov.it/idp/profile/SAML2/Redirect/SSO",
      "SingleSignOutServiceUrlRedirect": "https://preproduzione.idserver.servizicie.interno.gov.it/idp/profile/SAML2/Redirect/SLO",
      "Type": "StagingProvider"
    },
    "Certificate": {
      "Source": "Store/Raw/File/None",
      "Store": {
        "Location": "CurrentUser",
        "Name": "My",
        "FindType": "FindBySubjectName",
        "FindValue": "HackDevelopers",
        "validOnly": false
      },
      "File": {
        "Path": "xxx.pfx",
        "Password": "xxx"
      },
      "Raw": {
        "Certificate": "test",
        "Password": "test"
      }
    },
    "EntityId": "https://entityID",
    "AssertionConsumerServiceIndex": 0,
    "AttributeConsumingServiceIndex": 0,
    "SecurityLevel": 3,
    "RequestMethod": "Post",
    "CacheIdpMetadata": false
  }
```

`Type` dell'IdentityProvider può valere `ProductionProvider`, `StagingProvider` (ambiente di pre-produzione) o `DevelopmentProvider`. `SecurityLevel` ha default `3` (livello richiesto dalla CIE) e `RequestMethod` può valere `Post` (default) o `Redirect`.
La configurazione del certificato del SP avviene specificando nel campo `Source` uno tra i valori `Store/File/Raw/None` (nel caso di `None` non verrà caricato un certificato durante lo startup, ma sarà necessario fornirne uno a runtime, tramite l'uso dei `CustomCieEvents`, che verranno presentati più nel dettaglio nella sezione successiva) e compilando opportunamente la sezione corrispondente al valore specificato. Le sezioni non usate (quelle cioè corrispondenti agli altri valori) potranno essere tranquillamente eliminate dal file di configurazione, dal momento che non verranno lette.

In alternativa, è possibile configurare tutte le suddette opzioni programmaticamente, dal metodo `AddCie(options => ...)`.
Gli endpoint di callback per le attività di signin e signout sono impostati di default, rispettivamente, a `/signin-cie` e `/signout-cie`, ma laddove fosse necessario modificare queste impostazioni, è possibile sovrascriverle (sia da configurazione che da codice) reimpostando le options `CallbackPath` e `RemoteSignOutPath`.

# Login e logout
Il login si avvia con una `Challenge` sullo schema `CieDefaults.AuthenticationScheme`, il logout con una `SignOut`:

```csharp
public IActionResult Login()
    => Challenge(new AuthenticationProperties { RedirectUri = "/home/loggedin" }, CieDefaults.AuthenticationScheme);

public IActionResult Logout()
    => SignOut(new AuthenticationProperties { RedirectUri = "/home/loggedout" }, CieDefaults.AuthenticationScheme);
```

Per terminare anche la sessione locale aggiungere al `SignOut` lo schema dei cookie: `SignOut(props, CookieAuthenticationDefaults.AuthenticationScheme, CieDefaults.AuthenticationScheme)`.

Dopo il login i dati dell'utente sono disponibili come claim del `ClaimsPrincipal`, leggibili con i metodi di estensione `FindFirst`/`FindFirstValue` e la classe `CieClaimTypes`:

```csharp
var fiscalNumber = User.FindFirstValue(CieClaimTypes.FiscalNumber);
```

I claim disponibili sono `Name`, `FamilyName`, `FiscalNumber`, `DateOfBirth` e `RawFiscalNumber`, e vengono valorizzati solo se richiesti nell'`AttributeConsumingService` del metadata (campo `ClaimTypes`) e restituiti dalla CIE.

# Opzioni
Oltre a quelle viste nella sezione di configurazione, `CieOptions` espone le seguenti opzioni (impostabili da codice e, dove indicato, anche da configurazione):

| Opzione | Default | Descrizione |
| --- | --- | --- |
| `CallbackPath` | `/signin-cie` | Endpoint che riceve la Response di login dell'IdP. |
| `RemoteSignOutPath` | `/signout-cie` | Endpoint che riceve le richieste e le risposte di logout dell'IdP. |
| `SignOutScheme` | schema di `SignIn` | Schema usato per terminare la sessione locale in seguito a un logout remoto. |
| `SkipUnrecognizedRequests` | `true` da configurazione, `false` da codice | Se `true`, le richieste al `CallbackPath` che non contengono una risposta CIE vengono lasciate passare agli altri middleware. |
| `AllowUnsolicitedLogins` | `false` | Consente risposte non precedute da una richiesta (sconsigliato). |
| `UseTokenLifetime` | `false` da configurazione, `true` da codice | La durata della sessione segue quella dell'asserzione. |
| `CacheIdpMetadata` | `false` | Mantiene in cache per 24 ore il metadata dell'IdP scaricato. Se il rinnovo fallisce continua a usare la copia precedente e riprova dopo un minuto. |
| `PrincipalNameClaimType` | `FiscalNumber` | Claim usato come nome del `ClaimsPrincipal` (solo da codice). |
| `ServiceProvidersMetadataEndpointsBasePath` | `/metadata-cie` | Percorso base degli endpoint dei metadata (solo da codice). |
| `SignatureValidation` | vedi upgrade 2.x → 3.x | Algoritmi di firma accettati e controllo della struttura delle firme. |

Gli eventi disponibili in `CieOptions.Events` (o da override di `CieEvents`) sono: `OnTokenCreating`, `OnRedirectToIdentityProvider`, `OnMessageReceived`, `OnAuthenticationSuccess`, `OnAuthenticationFailed` e `OnRemoteSignOut`.

# Punti d'estensione
E' possibile intercettare le varie fasi di esecuzione del RemoteAuthenticator, effettuando l'override degli eventi esposti dalla option Events, ed eventualmente utilizzare la DependencyInjection per avere a disposizione i vari servizi configurati nella webapp.
Questo torna utile sia in fase di inspection delle request e delle response da/verso l'identity provider di CIE3.0, sia per personalizzare, a runtime, alcuni parametri per la generazione della richiesta SAML (ad esempio nel caso in cui si voglia implementare la multitenancy). Ad esempio

```csharp
public void ConfigureServices(IServiceCollection services)
{
    services.AddControllersWithViews();
    services
        .AddAuthentication(o => {
            o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            o.DefaultChallengeScheme = CieDefaults.AuthenticationScheme;
        })
        .AddCie(o => {
            o.Events.OnTokenCreating = async (s) => await s.HttpContext.RequestServices.GetRequiredService<CustomCieEvents>().TokenCreating(s);
	    o.Events.OnAuthenticationSuccess = async (s) => await s.HttpContext.RequestServices.GetRequiredService<CustomCieEvents>().AuthenticationSuccess(s);
            o.LoadFromConfiguration(Configuration);
        })
        .AddCookie();
    services.AddScoped<CustomCieEvents>();
}

.....

public class CustomCieEvents : CieEvents
{
    private readonly IMyService _myService;
    public CustomCieEvents(IMyService myService)
    {
        _myService = myService;
    }

    public override Task TokenCreating(SecurityTokenCreatingContext context)
    {
        var customConfig = _myService.ReadMyCustomConfigFromWhereverYouWant();
        context.TokenOptions.EntityId = customConfig.EntityId;
        context.TokenOptions.AssertionConsumerServiceIndex = customConfig.AssertionConsumerServiceIndex;
        context.TokenOptions.AttributeConsumingServiceIndex = customConfig.AttributeConsumingServiceIndex;
        context.TokenOptions.Certificate = customConfig.Certificate;
        context.TokenOptions.SecurityLevel = customConfig.SecurityLevel;
        context.TokenOptions.RequestMethod = customConfig.RequestMethod;

        return base.TokenCreating(context);
    }
    
    public override Task AuthenticationSuccess(AuthenticationSuccessContext context)
    {
        var principal = context.Principal;
	
	// Recupero dati provenienti da Cie da ClaimsPrincipal
        var name = principal.FindFirst(CieClaimTypes.Name);
        var familyName = principal.FindFirst(CieClaimTypes.FamilyName);
        var email = principal.FindFirst(CieClaimTypes.Email);
        var dateOfBirth = principal.FindFirst(CieClaimTypes.DateOfBirth);
	
        return base.AuthenticationSuccess(context);
    }
}
```

# Generazione Metadata Service Provider
La libreria è dotata della possibilità di generare dinamicamente dei metadata per Service Provider conformi ai profili privati e pubblici indicati nel **Manuale Tecnico** CIE.

E' possibile aggiungere nuovi ServiceProvider sia in maniera procedurale, in fase di `Startup`, come segue:

```csharp
.AddCie(o =>
{
    o.LoadFromConfiguration(Configuration);
    o.ServiceProviders.AddRange(GetServiceProviders(o));
})

......

private List<Authentication.Models.ServiceProviders.ServiceProvider> GetServiceProviders(CieOptions o)
{
    return new List<Authentication.Models.ServiceProviders.ServiceProvider>(){
	    new ServiceProviderStandard()
                {
                    FileName = "metadata.xml",
                    Certificate = _options.Certificate,
                    Id = Guid.NewGuid(),
                    EntityId = _options.EntityId,
                    SingleLogoutServiceLocations = new List<SingleLogoutService>() {
                        new SingleLogoutService() {
                                Location = "https://localhost:5001/signout-cie",
                                ProtocolBinding = ProtocolBinding.POST
                        }
                    },
                    AssertionConsumerServices = new System.Collections.Generic.List<AssertionConsumerService>() {
                        new AssertionConsumerService(){
                            Index = 0,
                            IsDefault = true,
                            Location = "https://localhost:5001/signin-cie",
                            ProtocolBinding = ProtocolBinding.POST
                        },
                        new AssertionConsumerService() {
                            Index = 1,
                            IsDefault = false,
                            Location = "https://localhost:5001/signin-cie",
                            ProtocolBinding = ProtocolBinding.Redirect
                        }
                    },
                    AttributeConsumingServices = new System.Collections.Generic.List<AttributeConsumingService>() {
                        new AttributeConsumingService() {
                            Index = 0,
                            ServiceDescription = "Service 1 Description",
                            ClaimTypes = new CieClaimTypes[] {
                                CieClaimTypes.Name,
                                CieClaimTypes.FamilyName,
                                CieClaimTypes.FiscalNumber,
                                CieClaimTypes.DateOfBirth
                            }
                        },
                        new AttributeConsumingService() {
                            Index = 1,
                            ServiceDescription = "Service 2 Description",
                            ClaimTypes = new CieClaimTypes[] {
                                CieClaimTypes.Name,
                                CieClaimTypes.FamilyName,
                                CieClaimTypes.FiscalNumber,
                                CieClaimTypes.DateOfBirth
                            }
                        }
                    },
                    OrganizationName = "Organizzazione fittizia per il collaudo",
                    OrganizationDisplayName = "Oganizzazione fittizia per il collaudo", 
                    OrganizationURL = "https://www.asfweb.it/",
                    ContactPersons = new System.Collections.Generic.List<IContactPerson>() {
                        new PrivateContactPerson() {
                            ContactType = Authentication.Saml.SP.ContactTypeType.administrative,
                            Company = "Partner Tecnologico per Soluzioni di Identità Federata s.r.l.",
                            EmailAddress = new string[] { "info.cie@partnertecnologicoidfederata.com" },
                            TelephoneNumber = new string[] { "+390999135792" },
                            VATNumber = "IT01234567890",
                            FiscalCode = "9876543210",
                            NACE2Codes = new string[] { "CODICE_ATECO" },
                            Municipality = "CODICE_ISTAT_SEDE"
                        }
                    }
                },
.......
```
sia utilizzando una classe che implementa l'interfaccia `IServiceProvidersFactory` e configurandola come segue:

```csharp
.AddCie(o =>
{
    o.LoadFromConfiguration(Configuration);
})
.AddServiceProvidersFactory<ServiceProvidersFactory>();

........

public class ServiceProvidersFactory : IServiceProvidersFactory
{
	public Task<List<ServiceProvider>> GetServiceProviders()
	    => Task.FromResult(new List<ServiceProvider>() {
		new Authentication.Models.ServiceProviders.ServiceProviderStandard()
		{
..............
```

Infine, per poter esporre gli endpoint dei metadata relativi ai Service Provider registrati, sarà necessario aggiungere la seguente riga:
```csharp
app.AddCieSPMetadataEndpoints();
```

Tutti i metadata generati vengono automaticamente esposti su endpoint diversi, che hanno come BasePath `/metadata-cie` (ad esempio, un metadata definito con NomeFile = `metadata.xml` verrà esposto sull'endpoint `/metadata-cie/metadata.xml`): il BasePath può essere cambiato, sovrascrivendo la proprietà `ServiceProvidersMetadataEndpointsBasePath` sulle `CieOptions` nello `Startup.cs`.

Il `ServiceName` di ogni `AttributeConsumingService` è un UUID (formato `urn:uuid:...`) che, per default, viene derivato in modo deterministico da `EntityId` e `Index`: il metadata generato resta quindi identico tra una richiesta e l'altra. Se si desidera un valore specifico è possibile indicarlo con la proprietà `ServiceNameUuid` (con o senza il prefisso `urn:uuid:`), che deve essere un UUID valido:
```csharp
new AttributeConsumingService() {
    Index = 0,
    ServiceNameUuid = "11111111-2222-3333-4444-555555555555", // opzionale
    ServiceDescription = "Service 1 Description",
    ClaimTypes = new CieClaimTypes[] { CieClaimTypes.Name }
}
```

All'interno dell'esempio `CIE.AspNetCore.WebApp` è presente un ServiceProvider di esempio per ogni tipologia di profilo, sia configurato in maniera procedurale, sia tramite `IServiceProvidersFactory`.

# Log Handling
Dalla versione 2.0.0 è possibile specificare un custom LogHandler al fine di implementare la strategia di salvataggio dei Log di Request/Response che si preferisce.
E' sufficiente implementare la seguente classe:

```csharp
public class LogHandler : ILogHandler
{
    public Task LogPostRequest(PostRequest request)
    {
        // Persist your request
    }

    public Task LogPostResponse(PostResponse response)
    {
        // Persist your response
    }

    public Task LogRedirectRequest(RedirectRequest request)
    {
        // Persist your request
    }

    public Task LogRedirectResponse(RedirectResponse response)
    {
        // Persist your response
    }
}
```

ed effettuare l'opportuna registrazione nello Startup come segue:

```csharp
services.AddAuthentication(/* ... */)
                .AddCie(/* ... */)
                .AddLogHandler<LogHandler>()
                /* add other Cie-related services.... */;
```


# Error Handling
La libreria può, in qualunque fase (sia in fase di creazione della Request sia in fase di gestione della Response), sollevare eccezioni.
Un tipico scenario è quello in cui vengono ricevuti i codici di errore previsti dal protocollo (n.19, n.20, ecc....), in tal caso la libreria solleva un'eccezione contenente il corrispondente messaggio d'errore localizzato, richiesto dalle specifiche CIE3.0, che è possibile gestire (ad esempio per la visualizzazione) utilizzando il normale flusso previsto per AspNetCore. L'esempio seguente fa uso del middleware di ExceptionHandling di AspNetCore.

```csharp
public void Configure(IApplicationBuilder app, IHostEnvironment env)
{
    ...
    app.UseExceptionHandler("/Home/Error");
    ...
}

.......

// HomeController
[AllowAnonymous]
public async Task<IActionResult> Error()
{
    var exceptionHandlerPathFeature =
        HttpContext.Features.Get<IExceptionHandlerPathFeature>();

    string errorMessage = string.Empty;

    if (exceptionHandlerPathFeature?.Error != null)
    {
        var messages = FromHierarchy(exceptionHandlerPathFeature?.Error, ex => ex.InnerException)
            .Select(ex => ex.Message)
            .ToList();
        errorMessage = String.Join(" ", messages);
    }

    return View(new ErrorViewModel
    {
        RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier,
        Message = errorMessage
    });
}

private IEnumerable<TSource> FromHierarchy<TSource>(TSource source,
            Func<TSource, TSource> nextItem,
            Func<TSource, bool> canContinue)
{
    for (var current = source; canContinue(current); current = nextItem(current))
    {
        yield return current;
    }
}

private IEnumerable<TSource> FromHierarchy<TSource>(TSource source,
    Func<TSource, TSource> nextItem)
    where TSource : class
{
    return FromHierarchy(source, nextItem, s => s != null);
}
```

# Compliance
La libreria è stata oggetto di collaudo da parte dell'Istituto Poligrafico e Zecca dello Stato, ha superato tutti i test di [spid-saml-check](https://github.com/italia/spid-saml-check) ed è compliant con le direttive specificate nel manuale operativo di CIE.

# Upgrade dalla versione 2.x alla 3.x
La versione 3.0.0 introduce le seguenti modifiche, alcune delle quali non retrocompatibili:

- **Framework supportati**: `net11.0`, `net10.0`, `net9.0` e `net8.0`. Sono stati rimossi `net7.0` e `net6.0`, non più supportati da Microsoft: chi li utilizza deve restare sulla versione 2.x oppure migrare a un framework supportato.
- **`ServiceName` del metadata stabile**: nel metadata generato da `ServiceProviderStandard`, il `ServiceName` di ogni `AttributeConsumingService` non è più un UUID nuovo a ogni serializzazione, ma un UUID deterministico (v5) derivato da `EntityId` e `Index`. Il metadata esposto non cambia quindi tra una richiesta e l'altra, e coincide con quello caricato sul portale di federazione. **Attenzione**: il valore è diverso da quello generato casualmente dalle versioni precedenti; dopo l'aggiornamento verificare che il metadata esposto coincida con quello registrato e, se necessario, ricaricarlo oppure indicare il valore desiderato con la nuova proprietà `ServiceNameUuid` (vedi [Generazione Metadata Service Provider](#generazione-metadata-service-provider)).
- **Caricamento dei certificati**: su .NET 9 e successivi i certificati PKCS#12 vengono caricati con `X509CertificateLoader` e senza persistere la chiave privata, evitando l'errore `CryptographicException: Keyset does not exist`. Su .NET 8 il comportamento è invariato.
- **Cookie di stato**: il cookie `Cie.Properties` è ora emesso con `HttpOnly` (oltre a `Secure` e `SameSite=None`): è letto solo dal server quando l'IdP rimanda la risposta, quindi non è più accessibile da JavaScript. Eventuali workaround che lo leggono o lo cancellano via script non sono più possibili.
- **Cookie di stato**: il cookie `Cie.Properties` è ora emesso con `HttpOnly` (oltre a `Secure` e `SameSite=None`): è letto solo dal server quando l'IdP rimanda la risposta, quindi non è più accessibile da JavaScript. Eventuali workaround che lo leggono o lo cancellano via script non funzionano più.
- **Logout**: l'assenza della `LogoutRequest` nel cookie di sessione genera l'errore già previsto per le proprietà mancanti (`CiePropertiesNotFound`) invece di una `KeyNotFoundException`.
- **Sicurezza**: il download dei metadata dell'IdP usa ora la validazione standard del certificato TLS (prima era disabilitata) tramite il `Backchannel` delle opzioni, che può essere personalizzato con `BackchannelHttpHandler` se necessario; la cache dei metadata scade dopo 24 ore. La firma della `LogoutResponse` viene verificata con i certificati dell'IdP (prima veniva usata la chiave inclusa nel messaggio) e `SamlHandler.ValidateLogoutResponse` richiede quindi anche i metadata dell'IdP. Le firme con algoritmi deboli (SHA-1 e inferiori) vengono rifiutate: sono accettati RSA con SHA-256, SHA-384 e SHA-512. I messaggi XML contenenti un `DOCTYPE` non vengono più elaborati.
- **Verifica delle firme (`SignatureValidation`)**: la verifica della firma controlla ora anche la struttura del messaggio, come difesa dagli attacchi di tipo *XML signature wrapping*: ogni `Assertion` deve essere figlia diretta dell'elemento radice e firmata con una firma che referenzia il proprio `ID`, non sono ammesse firme in altre posizioni e gli `ID` referenziati devono essere univoci; un messaggio senza `Assertion` (ad esempio la `LogoutResponse`) deve essere firmato sulla radice. Gli algoritmi accettati sono configurabili: di default RSA con SHA-256, SHA-384, SHA-512 e digest SHA-256/384/512. Per un IdP particolare è possibile estendere l'elenco (sconsigliato per gli algoritmi deboli) o disattivare il controllo di struttura:
  ```json
  "SignatureValidation": {
    "AllowedSignatureAlgorithms": [ "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" ], // opzionale
    "AllowedDigestAlgorithms": [ "http://www.w3.org/2001/04/xmlenc#sha256" ], // opzionale
    "EnforceSignatureReferenceBinding": true // opzionale, default true
  }
  ```
  Le stesse opzioni sono disponibili nella proprietà `SignatureValidation` di `CieOptions`.
- **Esempio**: la webapp `CIE.AspNetCore.WebApp` è ora su `net11.0`.
- **Dipendenze**: aggiornate all'ultima versione disponibile per ciascun framework, inclusa `System.Security.Cryptography.Xml` (vulnerabilità note nelle versioni 8.0.2 e precedenti).

# Upgrade dalla versione 1.x alla 2.x
A partire dalla versione 2.0.0 è stata migliorata la gestione dei Log e dei CieEvents, e sono state apportate alcune modifiche alla sezione di configurazione.

Di seguito le modifiche agli appsettings:
- Sezione "Provider" 
  - Aggiunte le property "EntityId", "SingleSignOnServiceUrlPost", "SingleSignOutServiceUrlPost", "SingleSignOnServiceUrlRedirect", "SingleSignOutServiceUrlRedirect"
  - Eliminate le property "SingleSignOnServiceUrl", "SingleSignOutServiceUrl", "Method", "SecurityLevel"
- Sezione root, aggiunte le property "SecurityLevel" (default "3"), "RequestMethod" (default "POST")

Di seguito le modifiche ai CieEvents:
- Aggiunte le property "SecurityLevel" e "RequestMethod" all'oggetto "SecurityTokenCreatingOptions", che viene iniettato nel CieEvent "OnTokenCreating". Effettuando l'override di queste nuove property è possibile specificare, per request, il SecurityLevel e il RequestMethod desiderati. In caso contrario verranno utilizzati i valori di default o quelli specificati nella root della sezione di settings riportati sopra.

E' stata aggiunta la possibilità di specificare un custom LogHandler, come riportato nella sezione dedicata.


# Test e conformità

Il progetto `CIE.AspNetCore.Authentication.Tests` (xUnit v3 su Microsoft.Testing.Platform) esegue, senza strumenti esterni, i controlli di conformità del collaudo (metadata, AuthnRequest e Response, come in `spid-sp-test`) e i test dell'handler, su net8.0, net9.0, net10.0 e net11.0.

```
cd CIE.AspNetCore.Authentication
dotnet test --solution CIE.AspNetCore.Authentication.slnx
```

Per la coverage (cobertura) del codice critico:

```
dotnet test --solution CIE.AspNetCore.Authentication.slnx --framework net10.0 --coverage --coverage-output-format cobertura --coverage-settings <percorso assoluto di CIE.AspNetCore.Authentication.Tests/coverage.config>
```

La pipeline GitHub esegue gli stessi test, verifica che la coverage sia almeno dell'80% e lancia `spid-sp-test` sul sample. La pubblicazione NuGet parte da un tag `vX.Y.Z` (workflow `publish.yml`).

# Authors
* [Daniele Giallonardo](https://github.com/danielegiallonardo) (maintainer) - [Stefano Mostarda](https://github.com/sm15455)
