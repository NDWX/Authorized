using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Pug.Application.Security;

namespace Pug.Authorized.Rest;

/// <summary>
/// Handles the access control list management endpoints that
/// <see cref="WebApplicationExtensions.MapAuthorizationApis"/> maps.
/// </summary>
/// <remarks>
/// <para>
/// Every handler takes the purpose from the <c>purpose</c> header. A request without that header, or with an empty
/// one, names the blank purpose: ASP.NET Core drops a header whose value is empty, so the two cannot be told apart,
/// and IAuthorized treats a null purpose as the blank one.
/// </para>
/// <para>
/// Every handler serves the routes of every scope. A scope's routes carry only some of the <c>domain</c>,
/// <c>objectType</c> and <c>objectIdentifier</c> route values (see <see cref="ScopeOf"/>), so the handlers read the
/// scope from the request's route values rather than binding it as parameters.
/// </para>
/// </remarks>
public class WebApiHandler
{
	private readonly IAuthorized _authorized;

	public WebApiHandler( IAuthorized authorized )
	{
		_authorized = authorized;
	}

	// The scope a request addresses. A route value the route does not have means empty: the routes for a type in a
	// domain have no objectIdentifier, the routes for a whole domain have neither objectType nor objectIdentifier,
	// the routes for a type in every domain have no domain, and the routes for every domain have none of them.
	private static NounQualifier ScopeOf( HttpRequest request ) =>
		new ()
		{
			Domain = RouteValueOf( request, "domain" ),
			Type = RouteValueOf( request, "objectType" ),
			Identifier = RouteValueOf( request, "objectIdentifier" )
		};

	private static string RouteValueOf( HttpRequest request, string name ) =>
		request.RouteValues.TryGetValue( name, out object? value ) ? value as string ?? string.Empty : string.Empty;

	// Turns the exceptions IAuthorized throws for a refused or invalid request into responses: NotAuthorized into
	// 403, and ArgumentException (including ArgumentNullException) into 400 with its message. IAuthorized checks its
	// arguments before it reads or writes anything, so an ArgumentException means the request was invalid.
	private static async Task<IResult> RespondAsync( Func<Task<IResult>> handle )
	{
		try
		{
			return await handle().ConfigureAwait( false );
		}
		catch( NotAuthorized )
		{
			return Results.StatusCode( StatusCodes.Status403Forbidden );
		}
		catch( ArgumentException exception )
		{
			return Results.Problem( detail: exception.Message, statusCode: StatusCodes.Status400BadRequest );
		}
	}

	[ProducesResponseType( StatusCodes.Status400BadRequest )]
	[ProducesResponseType( StatusCodes.Status401Unauthorized )]
	[ProducesResponseType( StatusCodes.Status403Forbidden )]
	[ProducesResponseType( typeof(Permissions), StatusCodes.Status200OK )]
	public Task<IResult> GetEffectivePermissionAsync(
		HttpRequest request,
		[FromHeader] string? purpose,
		[Required, FromQuery] string subjectType,
		[Required, FromQuery] string subjectIdentifier,
		[Required, FromQuery] string action
	)
	{
		return RespondAsync(
			async () =>
			{
				Permissions permission = await _authorized.IsAuthorizedAsync(
											new Noun { Type = subjectType, Identifier = subjectIdentifier },
											action,
											ScopeOf( request ),
											null,
											purpose
										).ConfigureAwait( false );

				return Results.Ok( permission );
			} );
	}

	[ProducesResponseType( StatusCodes.Status400BadRequest )]
	[ProducesResponseType( StatusCodes.Status401Unauthorized )]
	[ProducesResponseType( StatusCodes.Status403Forbidden )]
	[ProducesResponseType( typeof(IEnumerable<SubjectAccessControlEntries>), StatusCodes.Status200OK )]
	public Task<IResult> GetAccessControlListsAsync(
		HttpRequest request,
		[FromHeader] string? purpose
	)
	{
		return RespondAsync(
			async () =>
			{
				IDictionary<Noun, IEnumerable<AccessControlEntry>> accessControlLists =
					await _authorized.GetAccessControlListsAsync( purpose, ScopeOf( request ) ).ConfigureAwait( false );

				// System.Text.Json cannot write a dictionary keyed by a Noun, so return one element per subject.
				return Results.Ok(
					accessControlLists.Select(
						subjectEntries => new SubjectAccessControlEntries
						{
							Subject = subjectEntries.Key, Entries = subjectEntries.Value
						} ) );
			} );
	}

	[ProducesResponseType( StatusCodes.Status400BadRequest )]
	[ProducesResponseType( StatusCodes.Status401Unauthorized )]
	[ProducesResponseType( StatusCodes.Status403Forbidden )]
	[ProducesResponseType( typeof(IEnumerable<AccessControlEntry>), StatusCodes.Status200OK )]
	public Task<IResult> GetAccessControlEntriesAsync(
		HttpRequest request,
		[FromHeader] string? purpose,
		[Required, FromRoute] string subjectType,
		[Required, FromRoute] string subjectIdentifier
	)
	{
		return RespondAsync(
			async () =>
			{
				IEnumerable<AccessControlEntry> accessControlEntries =
					await _authorized.GetAccessControlEntriesAsync(
						purpose,
						ScopeOf( request ),
						new Noun { Type = subjectType, Identifier = subjectIdentifier }
					).ConfigureAwait( false );

				return Results.Ok( accessControlEntries );
			} );
	}

	[ProducesResponseType( StatusCodes.Status400BadRequest )]
	[ProducesResponseType( StatusCodes.Status401Unauthorized )]
	[ProducesResponseType( StatusCodes.Status403Forbidden )]
	[ProducesResponseType( StatusCodes.Status200OK )]
	public Task<IResult> SetSubjectAccessControlEntries(
		HttpRequest request,
		[FromHeader] string? purpose,
		[Required, FromRoute] string subjectType,
		[Required, FromRoute] string subjectIdentifier,
		[Required, FromBody] IEnumerable<AccessControlEntryDefinition> accessControlEntries
	)
	{
		return RespondAsync(
			async () =>
			{
				await _authorized.SetAccessControlEntriesAsync(
					purpose,
					ScopeOf( request ),
					new Noun { Type = subjectType, Identifier = subjectIdentifier },
					accessControlEntries
				).ConfigureAwait( false );

				return Results.Ok();
			} );
	}

	[ProducesResponseType( StatusCodes.Status400BadRequest )]
	[ProducesResponseType( StatusCodes.Status401Unauthorized )]
	[ProducesResponseType( StatusCodes.Status403Forbidden )]
	[ProducesResponseType( StatusCodes.Status200OK )]
	public Task<IResult> SetAccessControlListsAsync(
		HttpRequest request,
		[FromHeader] string? purpose,
		[Required, FromBody] IEnumerable<SubjectAccessControlEntryDefinitions> accessControlLists
	)
	{
		return RespondAsync(
			async () =>
			{
				// IAuthorized takes a dictionary keyed by subject; the request body is an array, because
				// System.Text.Json cannot read a dictionary keyed by a Noun.
				Dictionary<Noun, IEnumerable<AccessControlEntryDefinition>> lists = new ();

				foreach( SubjectAccessControlEntryDefinitions? subjectEntries in accessControlLists )
				{
					if( subjectEntries?.Subject is null || subjectEntries.Entries is null )
						throw new ArgumentException(
							"Every element of the access control list needs a subject and its entries.",
							nameof(accessControlLists) );

					if( !lists.TryAdd( subjectEntries.Subject, subjectEntries.Entries ) )
						throw new ArgumentException(
							$"Subject {subjectEntries.Subject.Type}/{subjectEntries.Subject.Identifier} appears more than once in the access control list.",
							nameof(accessControlLists) );
				}

				await _authorized.SetAccessControlListsAsync( purpose, ScopeOf( request ), lists ).ConfigureAwait( false );

				return Results.Ok();
			} );
	}
}
