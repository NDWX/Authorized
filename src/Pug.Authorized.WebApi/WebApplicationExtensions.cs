using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Pug.Authorized.Rest;

public static class WebApplicationExtensions
{
	private static RouteHandlerBuilder Document( this RouteHandlerBuilder routeHandlerBuilder, string name )
	{
		return routeHandlerBuilder 
			.WithName( name )
			.WithTags( "Authorizations" )
#if NET8_0_OR_GREATER
			.WithOpenApi()
#endif
			;
	}
	
	/// <summary>
	/// Maps the access control list management endpoints under <paramref name="basePath"/>.
	/// </summary>
	/// <exception cref="InvalidOperationException">
	/// <see cref="WebApiHandler"/> is not registered; call
	/// <see cref="HostBuilderExtensions.AddAuthorizationWebApiHandler"/> when configuring services.
	/// </exception>
	public static WebApplication MapAuthorizationApis( this WebApplication webApplication,
														string basePath = "/authorizations" )
	{
		basePath = basePath.TrimEnd( '/' );
		basePath = basePath.StartsWith( '/' ) ? basePath : $"/{basePath}";

		WebApiHandler? webApiHandler = webApplication.Services.GetService<WebApiHandler>();

		// Without the handler there is nothing to map. Mapping nothing silently would leave a host with no endpoints
		// and no hint why, so fail at startup instead.
		if( webApiHandler is null )
			throw new InvalidOperationException(
				$"{nameof(WebApiHandler)} is not registered. Call {nameof(HostBuilderExtensions.AddAuthorizationWebApiHandler)} when configuring services." );

		webApplication.MapGet(
						$"{basePath}/objects/{{domain}}/{{objectType}}/{{objectIdentifier}}/effectivePermission",
						webApiHandler.GetEffectivePermissionAsync
					)
					.RequireAuthorization()
					.Document( nameof(webApiHandler.GetEffectivePermissionAsync) );

		webApplication.MapGet(
							$"{basePath}/objects/{{domain}}/{{objectType}}/{{objectIdentifier}}/accessControlLists",
							webApiHandler.GetAccessControlListsAsync
						)
					.RequireAuthorization()
					.Document( nameof(webApiHandler.GetAccessControlListsAsync) );

		webApplication.MapGet(
							$"{basePath}/objects/{{domain}}/{{objectType}}/{{objectIdentifier}}/accessControlLists/subjects/{{subjectType}}/{{subjectIdentifier}}",
							webApiHandler.GetAccessControlEntriesAsync
						)
					.RequireAuthorization()
					.Document( nameof(webApiHandler.GetAccessControlEntriesAsync) );

		webApplication.MapPost(
							$"{basePath}/objects/{{domain}}/{{objectType}}/{{objectIdentifier}}/accessControlLists/subjects/{{subjectType}}/{{subjectIdentifier}}",
							webApiHandler.SetSubjectAccessControlEntries
						)
					.RequireAuthorization()
					.Document( nameof(webApiHandler.SetSubjectAccessControlEntries) );
		
		webApplication.MapPost(
							$"{basePath}/objects/{{domain}}/{{objectType}}/{{objectIdentifier}}/accessControlLists/",
							webApiHandler.SetAccessControlListsAsync
						)
					.RequireAuthorization()
					.Document( nameof(webApiHandler.SetAccessControlListsAsync) );

		return webApplication;
	}
}