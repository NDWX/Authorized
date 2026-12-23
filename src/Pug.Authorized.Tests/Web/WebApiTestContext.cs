using System;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Pug.Authorized.Rest;
using Pug.Authorized.Tests.Mock;

namespace Pug.Authorized.Tests.Web;

/// <summary>
/// Serves the Web API in memory over <see cref="StandardTestContext"/>'s <see cref="IAuthorized"/>, as the
/// administrator.
/// </summary>
public sealed class WebApiTestContext : IAsyncDisposable, IDisposable
{
	public const string BasePath = "/authorizations";

	private readonly WebApplication _application;

	public StandardTestContext Standard { get; } = new ();

	public HttpClient Client { get; }

	public WebApiTestContext()
	{
		// Turns off reloading the configuration files on change, whose file watchers can exhaust the inotify limit
		// of a test host.
		WebApplicationBuilder builder =
			WebApplication.CreateBuilder( new[] { "--hostBuilder:reloadConfigOnChange=false" } );

		builder.WebHost.UseTestServer();

		builder.Services.AddSingleton( Standard.Authorized );
		builder.Services.AddAuthorizationWebApiHandler();

		// Every endpoint requires authorization; the request's principal does not matter, because IAuthorized
		// takes the current principal from Standard's identity accessor.
		builder.Services.AddAuthentication( AlwaysAuthenticatedHandler.Scheme )
				.AddScheme<AuthenticationSchemeOptions, AlwaysAuthenticatedHandler>( AlwaysAuthenticatedHandler.Scheme, null );
		builder.Services.AddAuthorization();

		_application = builder.Build();
		_application.UseAuthentication();
		_application.UseAuthorization();
		_application.MapAuthorizationApis( BasePath );

		_application.StartAsync().GetAwaiter().GetResult();

		Client = _application.GetTestClient();

		Standard.SetCurrentUser( DummyUserRoleProvider._administrator );
	}

	public async ValueTask DisposeAsync()
	{
		Client.Dispose();
		await _application.DisposeAsync();
		Standard.Dispose();
	}

	public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

	private sealed class AlwaysAuthenticatedHandler : AuthenticationHandler<AuthenticationSchemeOptions>
	{
		public const string Scheme = "Test";

		public AlwaysAuthenticatedHandler( IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger,
											UrlEncoder encoder ) : base( options, logger, encoder )
		{
		}

		protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
			Task.FromResult(
				AuthenticateResult.Success(
					new AuthenticationTicket(
						new ClaimsPrincipal( new ClaimsIdentity( new[] { new Claim( ClaimTypes.Name, "test" ) }, Scheme ) ),
						Scheme ) ) );
	}
}
