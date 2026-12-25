using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorize.Data.SqlLite;
using Pug.Effable;
using Xunit;

namespace Pug.Authorized.Data.SqlLite.Tests;

/// <summary>
/// Data-layer tests for <see cref="AuthorizationDataSession.GetAccessControlEntryDefinitionsForActionAsync"/>,
/// the lookup that permission checks rely on. It must match the action exactly; the SQL 'like' operator it
/// replaced treated '%' and '_' as wildcards and ignored letter case.
/// </summary>
/// <remarks>
/// The class has its own <see cref="SqliteTestContext"/>, and therefore its own database file, so the rows
/// below are not disturbed by the other test classes.
/// </remarks>
public class SqliteActionMatchingTests : IClassFixture<SqliteTestContext>, IAsyncLifetime
{
	private static readonly NounQualifier Object1 = new ()
	{
		Domain = "DEFAULT",
		Type = "OBJECT",
		Identifier = "OBJECT1"
	};

	// entries stored for every domain have empty domain, type and identifier
	private static readonly NounQualifier AllDomains = new ()
	{
		Domain = string.Empty,
		Type = string.Empty,
		Identifier = string.Empty
	};

	private static readonly Noun User1 = new () { Type = SubjectTypes.User, Identifier = "USER1" };

	private SqliteTestContext TestContext { get; }

	public SqliteActionMatchingTests( SqliteTestContext testContext )
	{
		TestContext = testContext;
	}

	/// <summary>
	/// Runs before each test. It replaces the rows for <see cref="User1"/> so every test starts from the same
	/// data: on <see cref="Object1"/>, the actions VIEW and VIEW1; for all domains, the action EXPORT.
	/// </summary>
	public async Task InitializeAsync()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.DeleteAccessControlEntriesAsync( SqliteTestContext.Purpose, Object1, User1 );
		await dataSession.DeleteAccessControlEntriesAsync( SqliteTestContext.Purpose, AllDomains, User1 );

		await dataSession.InsertAsync( SqliteTestContext.Purpose, Object1, User1, NewEntry( "VIEW" ) );
		await dataSession.InsertAsync( SqliteTestContext.Purpose, Object1, User1, NewEntry( "VIEW1" ) );
		await dataSession.InsertAsync( SqliteTestContext.Purpose, AllDomains, User1, NewEntry( "EXPORT" ) );
	}

	public Task DisposeAsync() => Task.CompletedTask;

	private AccessControlEntry NewEntry( string action ) =>
		new ()
		{
			Identifier = TestContext.GenerateNewIdentifier(),
			Definition = new AccessControlEntryDefinition()
			{
				Action = action,
				Permissions = Permissions.Allowed,
				Context = Array.Empty<AccessControlContextEntry>()
			},
			Registration = new ActionContext<Reference>()
			{
				Actor = new Reference() { Type = "USER", Identifier = "ADMINISTRATOR" },
				Timestamp = TestContext.TestStartDateTime
			}
		};

	private async Task<IEnumerable<AccessControlEntryDefinition>> GetDefinitionsAsync( NounQualifier scope, string action )
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		return await dataSession.GetAccessControlEntryDefinitionsForActionAsync(
				SqliteTestContext.Purpose, scope, User1, action );
	}

	[Fact]
	public async Task ExactActionShouldReturnOnlyThatAction()
	{
		AccessControlEntryDefinition definition = Assert.Single( await GetDefinitionsAsync( Object1, "VIEW" ) );

		Assert.Equal( "VIEW", definition.Action );
		Assert.Equal( Permissions.Allowed, definition.Permissions );
	}

	[Theory]
	[InlineData( "%" )]      // 'like' wildcard for any sequence: would match VIEW and VIEW1
	[InlineData( "VIEW_" )]  // 'like' wildcard for one character: would match VIEW1
	[InlineData( "V%" )]
	[InlineData( "view" )]   // SQLite 'like' ignores ASCII letter case: would match VIEW
	[InlineData( "View1" )]
	public async Task ActionShouldNotBeTreatedAsAPattern( string action )
	{
		Assert.Empty( await GetDefinitionsAsync( Object1, action ) );
	}

	[Theory]
	[InlineData( null )]
	[InlineData( "" )]
	[InlineData( "   " )]
	public async Task BlankActionShouldBeRejected( string action )
	{
		await Assert.ThrowsAsync<ArgumentException>( () => GetDefinitionsAsync( Object1, action ) );
	}

	[Fact]
	public async Task AllDomainsScopeShouldReturnEntriesStoredForAllDomains()
	{
		AccessControlEntryDefinition definition = Assert.Single( await GetDefinitionsAsync( AllDomains, "EXPORT" ) );

		Assert.Equal( "EXPORT", definition.Action );
	}

	[Fact]
	public async Task NullScopeFieldsShouldBeTreatedAsEmpty()
	{
		Assert.Single( await GetDefinitionsAsync( new NounQualifier(), "EXPORT" ) );
	}

	[Fact]
	public async Task ScopeShouldBeMatchedExactly()
	{
		// the all-domains EXPORT entry is not stored against Object1, and Object1's entries are not stored
		// for all domains; widening to broader scopes is the business logic's job, not the data layer's
		Assert.Empty( await GetDefinitionsAsync( Object1, "EXPORT" ) );
		Assert.Empty( await GetDefinitionsAsync( AllDomains, "VIEW" ) );
	}

	[Fact]
	public async Task ListingShouldReturnEveryActionForTheExactObject()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		IEnumerable<AccessControlEntry> entries =
			await dataSession.GetAccessControlEntriesAsync( SqliteTestContext.Purpose, Object1, User1 );

		Assert.Equal( new[] { "VIEW", "VIEW1" }, entries.Select( x => x.Definition.Action ).OrderBy( x => x ) );
	}
}
