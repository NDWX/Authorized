using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Tests.Mock;
using Xunit;

namespace Pug.Authorized.Tests.Web;

/// <summary>
/// The Web API over HTTP, for every scope (GitHub issue #10). Each test uses its own domain, object type and
/// subject, so that entries one test sets at a broad scope never answer another test's request.
/// </summary>
public class WebApiTests : IClassFixture<WebApiTestContext>
{
	private const string Purpose = "TEST";

	private readonly WebApiTestContext _context;

	public WebApiTests( WebApiTestContext context )
	{
		_context = context;
		_context.Standard.SetCurrentUser( DummyUserRoleProvider._administrator );
	}

	private static AccessControlEntryDefinition[] Allowed( string action ) =>
		new[]
		{
			new AccessControlEntryDefinition
			{
				Action = action, Permissions = Permissions.Allowed, Context = Array.Empty<AccessControlContextEntry>()
			}
		};

	private static Noun NewSubject() => new () { Type = SubjectTypes.User, Identifier = $"U{Guid.NewGuid():N}" };

	// The path under the base path that addresses a scope, and the scope IAuthorized should receive for it.
	private static (string Path, NounQualifier Scope) ScopeOf( string scopeKind )
	{
		string domain = $"D{Guid.NewGuid():N}", type = $"T{Guid.NewGuid():N}";

		return scopeKind switch
		{
			"object" => ( $"/objects/{domain}/{type}/O1",
						new NounQualifier { Domain = domain, Type = type, Identifier = "O1" } ),
			"typeInDomain" => ( $"/objects/{domain}/{type}",
								new NounQualifier { Domain = domain, Type = type, Identifier = string.Empty } ),
			"domain" => ( $"/objects/{domain}",
						new NounQualifier { Domain = domain, Type = string.Empty, Identifier = string.Empty } ),
			"typeInEveryDomain" => ( $"/objectTypes/{type}",
									new NounQualifier { Domain = string.Empty, Type = type, Identifier = string.Empty } ),
			"everyDomain" => ( string.Empty,
								new NounQualifier
								{
									Domain = string.Empty, Type = string.Empty, Identifier = string.Empty
								} ),
			_ => throw new ArgumentOutOfRangeException( nameof(scopeKind) )
		};
	}

	public static IEnumerable<object[]> ScopeKinds() =>
		new[] { "object", "typeInDomain", "domain", "typeInEveryDomain", "everyDomain" }
			.Select( scopeKind => new object[] { scopeKind } );

	// Sends a request with the given purpose header, or with no purpose header when purpose is null.
	private Task<HttpResponseMessage> SendAsync( HttpMethod method, string path, object? body = null,
												string? purpose = Purpose )
	{
		HttpRequestMessage request = new ( method, WebApiTestContext.BasePath + path );

		if( purpose is not null )
			request.Headers.Add( "purpose", purpose );

		if( body is not null )
			request.Content = JsonContent.Create( body );

		return _context.Client.SendAsync( request );
	}

	private static async Task<JsonElement> ReadJsonAsync( HttpResponseMessage response )
	{
		Assert.Equal( HttpStatusCode.OK, response.StatusCode );

		using JsonDocument document = JsonDocument.Parse( await response.Content.ReadAsStringAsync() );

		return document.RootElement.Clone();
	}

	private Task<IEnumerable<AccessControlEntry>> StoredEntriesAsync( NounQualifier scope, Noun subject ) =>
		_context.Standard.Authorized.GetAccessControlEntriesAsync( Purpose, scope, subject );

	[Theory]
	[MemberData( nameof(ScopeKinds) )]
	public async Task AccessControlListShouldBeSetAndReadAtTheScopeTheRouteAddresses( string scopeKind )
	{
		(string path, NounQualifier scope) = ScopeOf( scopeKind );
		Noun subject = NewSubject();

		HttpResponseMessage response = await SendAsync(
			HttpMethod.Post, $"{path}/accessControlLists",
			new[] { new { subject, entries = Allowed( "READ" ) } } );

		Assert.Equal( HttpStatusCode.OK, response.StatusCode );

		// Stored at exactly the scope the route addresses.
		Assert.Equal( "READ", Assert.Single( await StoredEntriesAsync( scope, subject ) ).Definition.Action );

		JsonElement list = await ReadJsonAsync( await SendAsync( HttpMethod.Get, $"{path}/accessControlLists" ) );

		JsonElement subjectEntries = Assert.Single( list.EnumerateArray() );
		Assert.Equal( subject.Identifier, subjectEntries.GetProperty( "subject" ).GetProperty( "identifier" ).GetString() );
		Assert.Equal( "READ",
					Assert.Single( subjectEntries.GetProperty( "entries" ).EnumerateArray() )
						.GetProperty( "definition" ).GetProperty( "action" ).GetString() );
	}

	[Theory]
	[MemberData( nameof(ScopeKinds) )]
	public async Task SubjectEntriesShouldBeSetAndReadAtTheScopeTheRouteAddresses( string scopeKind )
	{
		(string path, NounQualifier scope) = ScopeOf( scopeKind );
		Noun subject = NewSubject();
		string subjectPath = $"{path}/accessControlLists/subjects/{subject.Type}/{subject.Identifier}";

		HttpResponseMessage response = await SendAsync( HttpMethod.Post, subjectPath, Allowed( "WRITE" ) );

		Assert.Equal( HttpStatusCode.OK, response.StatusCode );
		Assert.Equal( "WRITE", Assert.Single( await StoredEntriesAsync( scope, subject ) ).Definition.Action );

		JsonElement entries = await ReadJsonAsync( await SendAsync( HttpMethod.Get, subjectPath ) );

		Assert.Equal( "WRITE",
					Assert.Single( entries.EnumerateArray() ).GetProperty( "definition" ).GetProperty( "action" )
						.GetString() );
	}

	[Theory]
	[MemberData( nameof(ScopeKinds) )]
	public async Task EffectivePermissionShouldBeCheckedAtTheScopeTheRouteAddresses( string scopeKind )
	{
		(string path, NounQualifier scope) = ScopeOf( scopeKind );
		Noun subject = NewSubject();

		await _context.Standard.Authorized.SetAccessControlEntriesAsync( Purpose, scope, subject, Allowed( "READ" ) );

		string query = $"?subjectType={subject.Type}&subjectIdentifier={subject.Identifier}";

		JsonElement allowed =
			await ReadJsonAsync( await SendAsync( HttpMethod.Get, $"{path}/effectivePermission{query}&action=READ" ) );
		JsonElement denied =
			await ReadJsonAsync( await SendAsync( HttpMethod.Get, $"{path}/effectivePermission{query}&action=DELETE" ) );

		Assert.Equal( (int)Permissions.Allowed, allowed.GetInt32() );
		Assert.Equal( (int)Permissions.Denied, denied.GetInt32() );
	}

	[Fact]
	public async Task AccessControlListPathWithATrailingSlashShouldStillBeAccepted()
	{
		(string path, NounQualifier scope) = ScopeOf( "object" );
		Noun subject = NewSubject();

		HttpResponseMessage response = await SendAsync(
			HttpMethod.Post, $"{path}/accessControlLists/", new[] { new { subject, entries = Allowed( "READ" ) } } );

		Assert.Equal( HttpStatusCode.OK, response.StatusCode );
		Assert.Single( await StoredEntriesAsync( scope, subject ) );
	}

	[Fact]
	public async Task RefusedReadShouldRespondForbidden()
	{
		(string path, _) = ScopeOf( "object" );

		_context.Standard.SetCurrentUser( DummyUserRoleProvider._user );

		HttpResponseMessage response = await SendAsync( HttpMethod.Get, $"{path}/accessControlLists" );

		Assert.Equal( HttpStatusCode.Forbidden, response.StatusCode );
	}

	[Fact]
	public async Task InvalidScopeShouldRespondBadRequest()
	{
		// A whitespace object type counts as empty, and an identifier needs a type.
		HttpResponseMessage response = await SendAsync( HttpMethod.Get, $"/objects/DEFAULT/%20/O1/accessControlLists" );

		Assert.Equal( HttpStatusCode.BadRequest, response.StatusCode );
	}

	[Fact]
	public async Task SubjectRepeatedInAnAccessControlListShouldRespondBadRequest()
	{
		(string path, NounQualifier scope) = ScopeOf( "object" );
		Noun subject = NewSubject();

		HttpResponseMessage response = await SendAsync(
			HttpMethod.Post, $"{path}/accessControlLists",
			new[]
			{
				new { subject, entries = Allowed( "READ" ) },
				new { subject, entries = Allowed( "WRITE" ) }
			} );

		Assert.Equal( HttpStatusCode.BadRequest, response.StatusCode );
		Assert.Empty( await StoredEntriesAsync( scope, subject ) );
	}

	[Fact]
	public async Task AccessControlListElementWithoutEntriesShouldRespondBadRequest()
	{
		(string path, _) = ScopeOf( "object" );

		HttpResponseMessage response = await SendAsync(
			HttpMethod.Post, $"{path}/accessControlLists", new[] { new { subject = NewSubject() } } );

		Assert.Equal( HttpStatusCode.BadRequest, response.StatusCode );
	}

	// A request without a purpose header, or with an empty one, names the blank purpose. ASP.NET Core drops a header
	// whose value is empty, so both cases reach the handler the same way.
	[Theory]
	[InlineData( "" )]
	[InlineData( null )]
	public async Task MissingOrEmptyPurposeHeaderShouldAddressTheBlankPurpose( string? purpose )
	{
		(string path, NounQualifier scope) = ScopeOf( "object" );
		Noun subject = NewSubject();
		string subjectPath = $"{path}/accessControlLists/subjects/{subject.Type}/{subject.Identifier}";

		HttpResponseMessage response = await SendAsync( HttpMethod.Post, subjectPath, Allowed( "READ" ), purpose );

		Assert.Equal( HttpStatusCode.OK, response.StatusCode );
		Assert.Single( await _context.Standard.Authorized.GetAccessControlEntriesAsync( string.Empty, scope, subject ) );
		Assert.Empty( await StoredEntriesAsync( scope, subject ) );

		JsonElement entries = await ReadJsonAsync( await SendAsync( HttpMethod.Get, subjectPath, purpose: purpose ) );

		Assert.Equal( "READ",
					Assert.Single( entries.EnumerateArray() ).GetProperty( "definition" ).GetProperty( "action" )
						.GetString() );

		JsonElement permission = await ReadJsonAsync(
									await SendAsync(
										HttpMethod.Get,
										$"{path}/effectivePermission?subjectType={subject.Type}&subjectIdentifier={subject.Identifier}&action=READ",
										purpose: purpose ) );

		Assert.Equal( (int)Permissions.Allowed, permission.GetInt32() );
	}
}
