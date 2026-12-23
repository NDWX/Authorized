using System;
using System.Linq;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Authorized.Data;
using Pug.Authorized.DependencyInjection;
using Pug.Authorized.Rest;
using Pug.Authorized.Tests.Mock;
using Xunit;

namespace Pug.Authorized.Tests;

/// <summary>
/// Registration through <see cref="IServiceCollectionExtensions.AddAuthorized"/> and the Web API extensions
/// (GitHub issue #7).
/// </summary>
public class DependencyInjectionTests : IClassFixture<StandardTestContext>
{
	private readonly StandardTestContext _testContext;

	public DependencyInjectionTests( StandardTestContext testContext )
	{
		_testContext = testContext;
	}

	// Registers what AddAuthorized needs from the host, then AddAuthorized itself.
	private void AddAuthorizedWithDependencies( IServiceCollection services )
	{
		services.AddSingleton<ISessionUserIdentityAccessor>( new DummySessionUserIdentityAccessor() );
		services.AddSingleton<IUserRoleProvider>( new DummyUserRoleProvider() );
		services.AddSingleton<IApplicationData<IAuthorizedDataStore>>( _testContext.DataStore );

		services.AddAuthorized(
			new Options { ManagementDomain = "MANAGEMENT", AdministratorRole = "ADMINISTRATORS" },
			new DefaultIdentifierGenerator() );
	}

	// Turns off reloading the configuration files on change, which would start a file watcher per application:
	// those watchers can exhaust the inotify limit of a test host.
	private static WebApplicationBuilder CreateWebApplicationBuilder() =>
		WebApplication.CreateBuilder( new[] { "--hostBuilder:reloadConfigOnChange=false" } );

	[Fact]
	public void AddAuthorizedShouldResolveIAuthorizedAsTheAuthorizedSingleton()
	{
		ServiceCollection services = new ();
		AddAuthorizedWithDependencies( services );

		using ServiceProvider provider = services.BuildServiceProvider();

		IAuthorized authorized = provider.GetRequiredService<IAuthorized>();

		Assert.Same( provider.GetRequiredService<Authorized>(), authorized );
		Assert.Same( authorized, provider.GetRequiredService<IAuthorized>() );
	}

	[Fact]
	public void WebApiHandlerShouldResolveAfterAddAuthorized()
	{
		ServiceCollection services = new ();
		AddAuthorizedWithDependencies( services );
		services.AddAuthorizationWebApiHandler();

		using ServiceProvider provider = services.BuildServiceProvider();

		Assert.NotNull( provider.GetRequiredService<WebApiHandler>() );
	}

	[Fact]
	public void MapAuthorizationApisShouldThrowWhenTheHandlerIsNotRegistered()
	{
		WebApplicationBuilder builder = CreateWebApplicationBuilder();
		AddAuthorizedWithDependencies( builder.Services );

		WebApplication app = builder.Build();

		InvalidOperationException exception =
			Assert.Throws<InvalidOperationException>( () => app.MapAuthorizationApis() );

		Assert.Contains( nameof(HostBuilderExtensions.AddAuthorizationWebApiHandler), exception.Message );
	}

	[Fact]
	public void MapAuthorizationApisShouldMapEveryEndpointWhenTheHandlerIsRegistered()
	{
		WebApplicationBuilder builder = CreateWebApplicationBuilder();
		AddAuthorizedWithDependencies( builder.Services );
		builder.Services.AddAuthorizationWebApiHandler();

		WebApplication app = builder.Build();

		app.MapAuthorizationApis();

		string[] routes = ( (IEndpointRouteBuilder)app ).DataSources
														.SelectMany( dataSource => dataSource.Endpoints )
														.OfType<RouteEndpoint>()
														.Select( endpoint => endpoint.RoutePattern.RawText )
														.ToArray();

		// Five endpoints for each of the five scopes: one object, a type in a domain, a whole domain, a type in every
		// domain, and every domain.
		Assert.Equal( 25, routes.Length );
		Assert.All( routes, route => Assert.StartsWith( "/authorizations/", route ) );
		// The access control list and subject routes each serve a GET and a POST, so three paths per scope.
		Assert.Equal( 15, routes.Distinct().Count() );
	}
}
