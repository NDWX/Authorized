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
	
	// The path under the base path of each scope's routes, and the suffix of its endpoint names. WebApiHandler reads
	// the scope from whichever of domain, objectType and objectIdentifier a route has; a missing one means empty.
	// The routes for one object keep the endpoint names they had before the other scopes were added.
	private static readonly (string Path, string NameSuffix)[] Scopes =
	{
		( "/objects/{domain}/{objectType}/{objectIdentifier}", string.Empty ),
		( "/objects/{domain}/{objectType}", "ForObjectTypeInDomain" ),
		( "/objects/{domain}", "ForDomain" ),
		( "/objectTypes/{objectType}", "ForObjectTypeInEveryDomain" ),
		( string.Empty, "ForEveryDomain" )
	};

	/// <summary>
	/// Maps the access control list management endpoints under <paramref name="basePath"/>, for each scope: one
	/// object, every object of a type in a domain, a whole domain, every object of a type in every domain, and every
	/// domain.
	/// </summary>
	/// <exception cref="InvalidOperationException">
	/// <see cref="WebApiHandler"/> is not registered; call
	/// <see cref="HostBuilderExtensions.AddAuthorizationWebApiHandler"/> when configuring services.
	/// </exception>
	public static WebApplication MapAuthorizationApis( this WebApplication webApplication,
														string basePath = "/authorizations" )
	{
		// "/", "" and "/authorizations/" all normalize to a path with a leading and no trailing slash, or to "" for
		// the root, so that the routes below never start with "//".
		basePath = basePath.Trim( '/' );
		basePath = basePath.Length == 0 ? string.Empty : $"/{basePath}";

		WebApiHandler? webApiHandler = webApplication.Services.GetService<WebApiHandler>();

		// Without the handler there is nothing to map. Mapping nothing silently would leave a host with no endpoints
		// and no hint why, so fail at startup instead.
		if( webApiHandler is null )
			throw new InvalidOperationException(
				$"{nameof(WebApiHandler)} is not registered. Call {nameof(HostBuilderExtensions.AddAuthorizationWebApiHandler)} when configuring services." );

		foreach( (string path, string nameSuffix) in Scopes )
		{
			string scopePath = basePath + path;

			webApplication.MapGet( $"{scopePath}/effectivePermission", webApiHandler.GetEffectivePermissionAsync )
						.RequireAuthorization()
						.Document( nameof(webApiHandler.GetEffectivePermissionAsync) + nameSuffix );

			webApplication.MapGet( $"{scopePath}/accessControlLists", webApiHandler.GetAccessControlListsAsync )
						.RequireAuthorization()
						.Document( nameof(webApiHandler.GetAccessControlListsAsync) + nameSuffix );

			webApplication.MapGet(
							$"{scopePath}/accessControlLists/subjects/{{subjectType}}/{{subjectIdentifier}}",
							webApiHandler.GetAccessControlEntriesAsync
						)
						.RequireAuthorization()
						.Document( nameof(webApiHandler.GetAccessControlEntriesAsync) + nameSuffix );

			webApplication.MapPost(
							$"{scopePath}/accessControlLists/subjects/{{subjectType}}/{{subjectIdentifier}}",
							webApiHandler.SetSubjectAccessControlEntries
						)
						.RequireAuthorization()
						.Document( nameof(webApiHandler.SetSubjectAccessControlEntries) + nameSuffix );

			webApplication.MapPost( $"{scopePath}/accessControlLists", webApiHandler.SetAccessControlListsAsync )
						.RequireAuthorization()
						.Document( nameof(webApiHandler.SetAccessControlListsAsync) + nameSuffix );
		}

		return webApplication;
	}
}