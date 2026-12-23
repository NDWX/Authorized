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
/// Every member of the data store must treat a null domain, type or identifier in a scope as an empty string,
/// because both mean "any". These tests cover the members that store, list and delete entries; the two
/// entry lookups are covered by <see cref="SqliteActionMatchingTests"/>.
/// </summary>
/// <remarks>
/// The class has its own <see cref="SqliteTestContext"/>, and therefore its own database file.
/// </remarks>
public class SqliteNullScopeFieldTests : IClassFixture<SqliteTestContext>, IAsyncLifetime
{
	private static readonly NounQualifier AllDomainsWithNulls = new ();

	private static readonly NounQualifier AllDomains = new ()
	{
		Domain = string.Empty,
		Type = string.Empty,
		Identifier = string.Empty
	};

	private static readonly NounQualifier ObjectTypeWithNullIdentifier = new ()
	{
		Domain = "DEFAULT",
		Type = "OBJECT",
		Identifier = null
	};

	private static readonly NounQualifier ObjectType = ObjectTypeWithNullIdentifier with { Identifier = string.Empty };

	private static readonly Noun User1 = new () { Type = SubjectTypes.User, Identifier = "USER1" };

	private SqliteTestContext TestContext { get; }

	public SqliteNullScopeFieldTests( SqliteTestContext testContext )
	{
		TestContext = testContext;
	}

	/// <summary>
	/// Runs before each test. It deletes every entry at the two scopes the tests use, addressing them with
	/// empty strings, so each test starts from an empty table whatever ran before it.
	/// </summary>
	public async Task InitializeAsync()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.DeleteAccessControlEntriesAsync( SqliteTestContext.Purpose, AllDomains );
		await dataSession.DeleteAccessControlEntriesAsync( SqliteTestContext.Purpose, ObjectType );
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

	[Fact]
	public async Task InsertWithNullScopeFieldsShouldStoreAtTheEmptyScope()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.InsertAsync( SqliteTestContext.Purpose, AllDomainsWithNulls, User1, NewEntry( "VIEW" ) );

		AccessControlEntry entry = Assert.Single(
				await dataSession.GetAccessControlEntriesAsync( SqliteTestContext.Purpose, AllDomains, User1 ) );

		Assert.Equal( "VIEW", entry.Definition.Action );
	}

	[Fact]
	public async Task InsertWithNullIdentifierShouldStoreAtTheTypeScope()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.InsertAsync( SqliteTestContext.Purpose, ObjectTypeWithNullIdentifier, User1, NewEntry( "VIEW" ) );

		Assert.Single( await dataSession.GetAccessControlEntriesAsync( SqliteTestContext.Purpose, ObjectType, User1 ) );
	}

	[Fact]
	public async Task ListsWithNullScopeFieldsShouldMatchTheEmptyScope()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.InsertAsync( SqliteTestContext.Purpose, AllDomains, User1, NewEntry( "VIEW" ) );

		IDictionary<Noun, IEnumerable<AccessControlEntry>> lists =
			await dataSession.GetAccessControlListsAsync( SqliteTestContext.Purpose, AllDomainsWithNulls );

		Assert.Equal( "VIEW", Assert.Single( lists[User1] ).Definition.Action );
	}

	[Fact]
	public async Task DeleteWithNullScopeFieldsShouldDeleteAtTheEmptyScope()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.InsertAsync( SqliteTestContext.Purpose, AllDomains, User1, NewEntry( "VIEW" ) );

		await dataSession.DeleteAccessControlEntriesAsync( SqliteTestContext.Purpose, AllDomainsWithNulls, User1 );

		Assert.Empty( await dataSession.GetAccessControlEntriesAsync( SqliteTestContext.Purpose, AllDomains, User1 ) );
	}

	[Fact]
	public async Task NullScopeShouldBeRejected()
	{
		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.GetAccessControlListsAsync( SqliteTestContext.Purpose, null ) );

		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.DeleteAccessControlEntriesAsync( SqliteTestContext.Purpose, null, User1 ) );

		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.InsertAsync( SqliteTestContext.Purpose, null, User1, NewEntry( "VIEW" ) ) );

		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.GetAccessControlEntriesAsync( SqliteTestContext.Purpose, null, User1 ) );

		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.GetAccessControlEntryDefinitionsForActionAsync( SqliteTestContext.Purpose, null, User1, "VIEW" ) );
	}
}
