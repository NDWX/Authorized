using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Pug.Application.Data;
using Pug.Application.Security;
using Xunit;

namespace Pug.Authorized.Data.Tests.Common;

/// <summary>
/// Runs the business logic in <see cref="Authorized"/> on a provider's data store: setting and replacing
/// entries, and checking permissions through the broader scopes.
/// </summary>
/// <remarks>
/// <para>
/// A provider's test project runs these tests by deriving a class that also implements
/// <c>IClassFixture</c> of its <see cref="DataStoreTestContext{TDataStore}"/>, and passing the fixture to
/// this constructor.
/// </para>
/// <para>
/// Every test works on a document in a domain of its own, made by <see cref="NewDocument"/>, so a grant made
/// by one test cannot answer another test's check. Entries for every domain are the exception, because every
/// test's document is in their scope: a test that stores one uses an object type made by
/// <see cref="NewType"/>, or an action no other test checks.
/// </para>
/// </remarks>
public abstract class AuthorizedContractTests<TDataStore>
	where TDataStore : class, IApplicationData<IAuthorizedDataStore>
{
	private const string Purpose = DataStoreTestContext<TDataStore>.Purpose;

	private static readonly Noun UserSubject = new () { Type = SubjectTypes.User, Identifier = TestPrincipals.User };

	private static readonly Dictionary<string, IEnumerable<string>> NoContext = new ();

	private DataStoreTestContext<TDataStore> TestContext { get; }

	protected AuthorizedContractTests( DataStoreTestContext<TDataStore> testContext )
	{
		TestContext = testContext;

		// Setting and listing entries checks that the current user may manage them, so the administrator does
		// both. A permission check names its subject explicitly and does not depend on the current user.
		TestContext.SetCurrentUser( TestPrincipals.Administrator );
	}

	private static NounQualifier NewDocument() =>
		new () { Domain = $"DOMAIN-{Guid.NewGuid():N}", Type = "DOCUMENT", Identifier = "DOCUMENT1" };

	// An object type of its own, for a test that stores entries for the type in every domain.
	private static string NewType() => $"TYPE-{Guid.NewGuid():N}";

	private static NounQualifier TypeInEveryDomain( string type ) =>
		new () { Domain = string.Empty, Type = type, Identifier = string.Empty };

	private static AccessControlEntryDefinition Definition( string action, Permissions permissions = Permissions.Allowed ) =>
		new ()
		{
			Action = action,
			Permissions = permissions,
			Context = Array.Empty<AccessControlContextEntry>()
		};

	private Task SetAsync( NounQualifier scope, params AccessControlEntryDefinition[] definitions ) =>
		TestContext.Authorized.SetAccessControlEntriesAsync( Purpose, scope, UserSubject, definitions );

	private Task<Permissions> IsAuthorizedAsync( string action, NounQualifier document ) =>
		TestContext.Authorized.IsAuthorizedAsync( UserSubject, action, document, NoContext, Purpose );

	[Fact]
	public async Task GrantedActionShouldBeAllowedAndOthersDenied()
	{
		NounQualifier document = NewDocument();

		await SetAsync( document, Definition( "READ" ) );

		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ", document ) );
		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( "WRITE", document ) );
	}

	[Theory]
	[InlineData( "%" )]
	[InlineData( "REA_" )]
	[InlineData( "R%" )]
	[InlineData( "read" )]
	public async Task ActionThatOnlyMatchesAGrantAsAPatternShouldBeDenied( string action )
	{
		NounQualifier document = NewDocument();

		await SetAsync( document, Definition( "READ" ) );

		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( action, document ) );
	}

	[Fact]
	public async Task GrantForTheTypeShouldApplyToAnObjectOfThatType()
	{
		NounQualifier document = NewDocument();

		await SetAsync( document with { Identifier = string.Empty }, Definition( "READ" ) );

		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ", document ) );
	}

	[Fact]
	public async Task DenialForTheObjectShouldOverrideGrantForTheType()
	{
		NounQualifier document = NewDocument();

		await SetAsync( document with { Identifier = string.Empty }, Definition( "READ" ) );
		await SetAsync( document, Definition( "READ", Permissions.Denied ) );

		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( "READ", document ) );
	}

	[Fact]
	public async Task GrantForAllDomainsShouldApplyToAnObjectInADomain()
	{
		NounQualifier allDomains = new () { Domain = string.Empty, Type = string.Empty, Identifier = string.Empty };

		await SetAsync( allDomains, Definition( "EXPORT" ) );

		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "EXPORT", NewDocument() ) );
	}

	[Fact]
	public async Task ReplacingEntriesShouldKeepTheIdentifierOfAnEntryThatIsKept()
	{
		NounQualifier document = NewDocument();

		await SetAsync( document, Definition( "READ" ), Definition( "WRITE" ) );

		AccessControlEntry originalRead =
			( await TestContext.Authorized.GetAccessControlEntriesAsync( Purpose, document, UserSubject ) )
			.Single( x => x.Definition.Action == "READ" );

		// READ is kept, WRITE is dropped and DELETE is added
		await SetAsync( document, Definition( "READ" ), Definition( "DELETE" ) );

		AccessControlEntry[] entries =
			( await TestContext.Authorized.GetAccessControlEntriesAsync( Purpose, document, UserSubject ) )
			.ToArray();

		Assert.Equal( new[] { "DELETE", "READ" }, entries.Select( x => x.Definition.Action ).OrderBy( x => x ) );

		AccessControlEntry keptRead = entries.Single( x => x.Definition.Action == "READ" );

		Assert.Equal( originalRead.Identifier, keptRead.Identifier );
		Assert.Equal( originalRead.Registration.Timestamp, keptRead.Registration.Timestamp );
		Assert.NotNull( keptRead.LastUpdate );

		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( "WRITE", document ) );
		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "DELETE", document ) );
	}

	[Fact]
	public async Task AccessControlListsShouldListTheSubjectsEntries()
	{
		NounQualifier document = NewDocument();

		await SetAsync( document, Definition( "READ" ) );

		IDictionary<Noun, IEnumerable<AccessControlEntry>> lists =
			await TestContext.Authorized.GetAccessControlListsAsync( Purpose, document );

		Assert.Equal( new[] { "READ" }, Assert.Contains( UserSubject, lists ).Select( x => x.Definition.Action ) );
	}

	// Every writer replaces the user's entries at one document with READ, which all of them share, and an
	// action of its own. Half replace them through SetAccessControlListsAsync, half through
	// SetAccessControlEntriesAsync. Without the lock on the document, a writer would not see the entries
	// another writer inserted while it ran: a shared action would then fail on the unique constraint, and the
	// writers' own actions would add up instead of replacing each other.
	[Fact]
	public async Task ConcurrentReplacementsOfOneSubjectShouldLeaveExactlyOneWritersEntries()
	{
		NounQualifier document = NewDocument();

		Task[] writers = Enumerable.Range( 1, 8 )
									.Select( i => Task.Run( () =>
									{
										AccessControlEntryDefinition[] definitions =
											{ Definition( "READ" ), Definition( $"ACTION{i}" ) };

										return i % 2 == 0
													? SetAsync( document, definitions )
													: TestContext.Authorized.SetAccessControlListsAsync(
														Purpose, document,
														new Dictionary<Noun, IEnumerable<AccessControlEntryDefinition>>
														{
															[UserSubject] = definitions
														} );
									} ) )
									.ToArray();

		await Task.WhenAll( writers );

		string[] actions =
			( await TestContext.Authorized.GetAccessControlEntriesAsync( Purpose, document, UserSubject ) )
			.Select( x => x.Definition.Action )
			.OrderBy( x => x )
			.ToArray();

		Assert.Equal( 2, actions.Length );
		Assert.Equal( "READ", actions[1] );
		Assert.Matches( "^ACTION[1-8]$", actions[0] );
	}

	[Fact]
	public async Task GrantForTheTypeInEveryDomainShouldApplyToAnObjectOfThatTypeInAnyDomain()
	{
		string type = NewType();

		await SetAsync( TypeInEveryDomain( type ), Definition( "READ" ) );

		// two domains no entry names, as a domain created after the grant would be
		NounQualifier document = NewDocument() with { Type = type };
		NounQualifier documentInAnotherDomain = NewDocument() with { Type = type };

		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ", document ) );
		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ", documentInAnotherDomain ) );
		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ", document with { Identifier = string.Empty } ) );

		// only that type
		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( "READ", NewDocument() with { Type = NewType() } ) );
	}

	[Fact]
	public async Task EntryInTheObjectsDomainShouldOverrideGrantForTheTypeInEveryDomain()
	{
		string type = NewType();
		NounQualifier deniedByDomain = NewDocument() with { Type = type };
		NounQualifier deniedByTypeInDomain = NewDocument() with { Type = type };

		await SetAsync( TypeInEveryDomain( type ), Definition( "READ" ) );
		await SetAsync( deniedByDomain with { Type = string.Empty, Identifier = string.Empty },
						Definition( "READ", Permissions.Denied ) );
		await SetAsync( deniedByTypeInDomain with { Identifier = string.Empty }, Definition( "READ", Permissions.Denied ) );

		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( "READ", deniedByDomain ) );
		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( "READ", deniedByTypeInDomain ) );
		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( "READ", NewDocument() with { Type = type } ) );
	}

	[Fact]
	public async Task GrantForTheTypeInEveryDomainShouldOverrideDenialForAllDomains()
	{
		// an action no other test checks, because the denial applies to every test's documents
		string action = $"ARCHIVE-{Guid.NewGuid():N}";
		string type = NewType();

		await SetAsync( new NounQualifier { Domain = string.Empty, Type = string.Empty, Identifier = string.Empty },
						Definition( action, Permissions.Denied ) );
		await SetAsync( TypeInEveryDomain( type ), Definition( action ) );

		Assert.Equal( Permissions.Allowed, await IsAuthorizedAsync( action, NewDocument() with { Type = type } ) );
		Assert.Equal( Permissions.Denied, await IsAuthorizedAsync( action, NewDocument() with { Type = NewType() } ) );
	}
}
