using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using System.Transactions;
using Pug.Application.Data;
using Pug.Application.Security;
using Pug.Effable;
using Xunit;

namespace Pug.Authorized.Data.Tests.Common;

/// <summary>
/// Holds a data provider to the behaviour that <see cref="IAuthorizedDataStore"/> documents.
/// </summary>
/// <remarks>
/// <para>
/// A provider's test project runs these tests by deriving a class that also implements
/// <c>IClassFixture</c> of its <see cref="DataStoreTestContext{TDataStore}"/>, and passing the fixture to
/// this constructor.
/// </para>
/// <para>
/// Every test stores its entries under a domain of its own, made by <see cref="NewObject"/>, so the tests do
/// not depend on each other or on the order they run in, even at the broader scopes of that domain.
/// </para>
/// </remarks>
public abstract class DataStoreContractTests<TDataStore>
	where TDataStore : class, IApplicationData<IAuthorizedDataStore>
{
	private const string Purpose = DataStoreTestContext<TDataStore>.Purpose;

	private static readonly Noun User1 = new () { Type = SubjectTypes.User, Identifier = "USER1" };
	private static readonly Noun User2 = new () { Type = SubjectTypes.User, Identifier = "USER2" };

	private static readonly Reference Administrator = new () { Type = "USER", Identifier = "ADMINISTRATOR" };

	private DataStoreTestContext<TDataStore> TestContext { get; }

	protected DataStoreContractTests( DataStoreTestContext<TDataStore> testContext )
	{
		TestContext = testContext;
	}

	private IAuthorizedDataStore GetSession() => TestContext.DataStore.GetSession();

	// The domain is in upper case so that a test can look it up in lower case.
	private static NounQualifier NewObject() =>
		new () { Domain = $"DOMAIN-{Guid.NewGuid():N}".ToUpperInvariant(), Type = "OBJECT", Identifier = "OBJECT1" };

	private AccessControlEntry NewEntry( string action, Permissions permissions = Permissions.Allowed ) =>
		new ()
		{
			Identifier = TestContext.GenerateNewIdentifier(),
			Definition = new AccessControlEntryDefinition
			{
				Action = action,
				Permissions = permissions,
				Context = Array.Empty<AccessControlContextEntry>()
			},
			Registration = new ActionContext<Reference> { Actor = Administrator, Timestamp = DateTime.UtcNow }
		};

	// The interface requires timestamps to be stored as given, but a database may keep less precision than
	// DateTime's 100-nanosecond ticks (PostgreSQL keeps microseconds) and may return another DateTimeKind
	// for the same instant. So the instants are compared, to the nearest microsecond.
	private static void AssertSameInstant( DateTime expected, DateTime actual )
	{
		TimeSpan difference = ( actual.ToUniversalTime() - expected.ToUniversalTime() ).Duration();

		Assert.True( difference < TimeSpan.FromTicks( 10 ), $"Expected {expected:o}, but got {actual:o}." );
	}

	[Fact]
	public async Task InsertedEntryShouldBeListedWithEveryDetail()
	{
		NounQualifier scope = NewObject();
		AccessControlEntry entry = NewEntry( "VIEW", Permissions.Denied );

		entry = entry with
		{
			Definition = entry.Definition with
			{
				Context = new[]
				{
					new AccessControlContextEntry
					{
						Key = "region",
						MatchType = AccessControlContextMatchType.In,
						Values = new[] { "EU", "US" }
					}
				}
			}
		};

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, entry );

		AccessControlEntry stored =
			Assert.Single( await dataSession.GetAccessControlEntriesAsync( Purpose, scope, User1 ) );

		Assert.Equal( entry.Identifier, stored.Identifier );
		Assert.Equal( "VIEW", stored.Definition.Action );
		Assert.Equal( Permissions.Denied, stored.Definition.Permissions );

		AccessControlContextEntry contextEntry = Assert.Single( stored.Definition.Context );
		Assert.Equal( "region", contextEntry.Key );
		Assert.Equal( AccessControlContextMatchType.In, contextEntry.MatchType );
		Assert.Equal( new[] { "EU", "US" }, contextEntry.Values );

		Assert.Equal( Administrator, stored.Registration.Actor );
		AssertSameInstant( entry.Registration.Timestamp, stored.Registration.Timestamp );

		Assert.Null( stored.LastUpdate );
	}

	[Fact]
	public async Task LastUpdateShouldBeStoredWhenGiven()
	{
		NounQualifier scope = NewObject();
		Reference updater = new () { Type = "USER", Identifier = "UPDATER" };
		DateTime updated = DateTime.UtcNow;

		AccessControlEntry entry = NewEntry( "VIEW" ) with
		{
			LastUpdate = new ActionContext<Reference> { Actor = updater, Timestamp = updated }
		};

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, entry );

		AccessControlEntry stored =
			Assert.Single( await dataSession.GetAccessControlEntriesAsync( Purpose, scope, User1 ) );

		Assert.NotNull( stored.LastUpdate );
		Assert.Equal( updater, stored.LastUpdate.Actor );
		AssertSameInstant( updated, stored.LastUpdate.Timestamp );
	}

	[Fact]
	public async Task ExistsShouldFollowInsertAndDeleteAndIdentifierShouldBeReusable()
	{
		NounQualifier scope = NewObject();
		AccessControlEntry entry = NewEntry( "VIEW" );

		using IAuthorizedDataStore dataSession = GetSession();

		Assert.False( await dataSession.AccessControlEntryExistsAsync( entry.Identifier ) );

		await dataSession.InsertAsync( Purpose, scope, User1, entry );
		Assert.True( await dataSession.AccessControlEntryExistsAsync( entry.Identifier ) );

		await dataSession.DeleteAccessControlEntriesAsync( Purpose, scope, User1 );
		Assert.False( await dataSession.AccessControlEntryExistsAsync( entry.Identifier ) );

		// the business logic updates an entry by deleting it and inserting it again with the same identifier
		await dataSession.InsertAsync( Purpose, scope, User1, entry );
		Assert.True( await dataSession.AccessControlEntryExistsAsync( entry.Identifier ) );
	}

	[Fact]
	public async Task InsertWithDuplicateIdentifierShouldFail()
	{
		AccessControlEntry entry = NewEntry( "VIEW" );

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, NewObject(), User1, entry );

		// a different scope and action, but the same identifier
		await Assert.ThrowsAnyAsync<DbException>(
				() => dataSession.InsertAsync( Purpose, NewObject(), User1,
												entry with { Definition = entry.Definition with { Action = "EDIT" } } )
			);
	}

	[Fact]
	public async Task InsertWithDuplicateActionForSubjectAtScopeShouldFail()
	{
		NounQualifier scope = NewObject();

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW" ) );

		// a different identifier and permission, but the same purpose, scope, subject and action
		await Assert.ThrowsAnyAsync<DbException>(
				() => dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW", Permissions.Denied ) )
			);
	}

	[Theory]
	[InlineData( "VIEW", 1 )]
	[InlineData( "%", 0 )]      // a wildcard for 'like'
	[InlineData( "VIEW_", 0 )]  // would match VIEW1 through 'like'
	[InlineData( "V%", 0 )]
	[InlineData( "view", 0 )]   // differs only in letter case
	[InlineData( "View1", 0 )]
	public async Task DefinitionsForActionShouldMatchTheActionExactly( string action, int expectedCount )
	{
		NounQualifier scope = NewObject();

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW" ) );
		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW1" ) );

		IEnumerable<AccessControlEntryDefinition> definitions =
			await dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, scope, User1, action );

		Assert.Equal( expectedCount, definitions.Count() );
		Assert.All( definitions, x => Assert.Equal( action, x.Action ) );
	}

	[Theory]
	[InlineData( null )]
	[InlineData( "" )]
	[InlineData( "   " )]
	public async Task DefinitionsForBlankActionShouldBeRejected( string action )
	{
		using IAuthorizedDataStore dataSession = GetSession();

		await Assert.ThrowsAsync<ArgumentException>(
				() => dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, NewObject(), User1, action )
			);
	}

	[Fact]
	public async Task LookupsShouldMatchPurposeAndScopeExactly()
	{
		NounQualifier scope = NewObject();
		NounQualifier typeScope = scope with { Identifier = string.Empty };

		using IAuthorizedDataStore dataSession = GetSession();

		// stored for every object of the type, not for the object
		await dataSession.InsertAsync( Purpose, typeScope, User1, NewEntry( "VIEW" ) );

		Assert.Empty( await dataSession.GetAccessControlEntriesAsync( Purpose, scope, User1 ) );
		Assert.Empty( await dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, scope, User1, "VIEW" ) );
		Assert.Empty( await dataSession.GetAccessControlListsAsync( Purpose, scope ) );

		Assert.Empty( await dataSession.GetAccessControlEntriesAsync( "OTHER", typeScope, User1 ) );
		Assert.Empty( await dataSession.GetAccessControlEntriesAsync(
						Purpose, typeScope with { Domain = typeScope.Domain.ToLowerInvariant() }, User1 ) );

		Assert.Single( await dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, typeScope, User1, "VIEW" ) );
	}

	[Fact]
	public async Task NullScopeFieldsShouldMeanTheSameAsEmptyOnes()
	{
		NounQualifier withNulls = NewObject() with { Identifier = null };
		NounQualifier withEmpty = withNulls with { Identifier = string.Empty };

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, withNulls, User1, NewEntry( "VIEW" ) );

		Assert.Single( await dataSession.GetAccessControlEntriesAsync( Purpose, withEmpty, User1 ) );
		Assert.Single( await dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, withEmpty, User1, "VIEW" ) );
		Assert.Single( await dataSession.GetAccessControlListsAsync( Purpose, withNulls ) );

		await dataSession.DeleteAccessControlEntriesAsync( Purpose, withNulls );

		Assert.Empty( await dataSession.GetAccessControlEntriesAsync( Purpose, withEmpty, User1 ) );
	}

	[Fact]
	public async Task AccessControlListsShouldGroupEveryEntryAtTheScopeBySubject()
	{
		NounQualifier scope = NewObject();

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW" ) );
		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "EDIT" ) );
		await dataSession.InsertAsync( Purpose, scope, User2, NewEntry( "VIEW" ) );

		// at a broader scope, so not part of the list
		await dataSession.InsertAsync( Purpose, scope with { Identifier = string.Empty }, User2, NewEntry( "DELETE" ) );

		IDictionary<Noun, IEnumerable<AccessControlEntry>> lists =
			await dataSession.GetAccessControlListsAsync( Purpose, scope );

		Assert.Equal( 2, lists.Count );
		Assert.Equal( new[] { "EDIT", "VIEW" }, lists[User1].Select( x => x.Definition.Action ).OrderBy( x => x ) );
		Assert.Equal( new[] { "VIEW" }, lists[User2].Select( x => x.Definition.Action ) );

		Assert.Empty( await dataSession.GetAccessControlListsAsync( Purpose, NewObject() ) );
	}

	[Fact]
	public async Task DeleteWithSubjectShouldDeleteOnlyThatSubjectsEntries()
	{
		NounQualifier scope = NewObject();

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW" ) );
		await dataSession.InsertAsync( Purpose, scope, User2, NewEntry( "VIEW" ) );

		await dataSession.DeleteAccessControlEntriesAsync( Purpose, scope, User1 );

		IDictionary<Noun, IEnumerable<AccessControlEntry>> lists =
			await dataSession.GetAccessControlListsAsync( Purpose, scope );

		Assert.Equal( new[] { User2 }, lists.Keys );
	}

	[Fact]
	public async Task DeleteWithoutSubjectShouldDeleteEverySubjectsEntriesAtThatScopeOnly()
	{
		NounQualifier scope = NewObject();
		NounQualifier typeScope = scope with { Identifier = string.Empty };

		using IAuthorizedDataStore dataSession = GetSession();

		await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW" ) );
		await dataSession.InsertAsync( Purpose, scope, User2, NewEntry( "VIEW" ) );
		await dataSession.InsertAsync( Purpose, typeScope, User1, NewEntry( "VIEW" ) );

		await dataSession.DeleteAccessControlEntriesAsync( Purpose, scope );

		Assert.Empty( await dataSession.GetAccessControlListsAsync( Purpose, scope ) );
		Assert.Single( await dataSession.GetAccessControlEntriesAsync( Purpose, typeScope, User1 ) );
	}

	[Fact]
	public async Task EveryMemberShouldRejectANullScope()
	{
		using IAuthorizedDataStore dataSession = GetSession();

		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.GetAccessControlEntriesAsync( Purpose, null, User1 ) );
		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, null, User1, "VIEW" ) );
		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.GetAccessControlListsAsync( Purpose, null ) );
		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.DeleteAccessControlEntriesAsync( Purpose, null ) );
		await Assert.ThrowsAsync<ArgumentNullException>(
				() => dataSession.InsertAsync( Purpose, null, User1, NewEntry( "VIEW" ) ) );
	}

	[Fact]
	public async Task InsertInsideAnUncompletedTransactionScopeShouldBeRolledBack()
	{
		// The business logic relies on the session's connection enlisting in the ambient transaction: replacing
		// a subject's entries deletes and re-inserts them, and both steps must commit or roll back together.
		AccessControlEntry entry = NewEntry( "VIEW" );

		using( new TransactionScope( TransactionScopeAsyncFlowOption.Enabled ) )
		{
			using IAuthorizedDataStore dataSession = GetSession();

			await dataSession.InsertAsync( Purpose, NewObject(), User1, entry );

			Assert.True( await dataSession.AccessControlEntryExistsAsync( entry.Identifier ) );

			// the scope is disposed without Complete(), so the insert is rolled back
		}

		using IAuthorizedDataStore checkSession = GetSession();

		Assert.False( await checkSession.AccessControlEntryExistsAsync( entry.Identifier ) );
	}

	// The business logic runs each write in a new Read Committed transaction and each read in a new Repeatable
	// Read one (see Authorized's UnitOfWorkScope, ReadOptions and WriteOptions).
	private static TransactionScope NewUnitOfWork( IsolationLevel isolationLevel ) =>
		new ( TransactionScopeOption.RequiresNew,
			new TransactionOptions { IsolationLevel = isolationLevel, Timeout = TransactionManager.DefaultTimeout },
			TransactionScopeAsyncFlowOption.Enabled );

	[Fact]
	public async Task InsertInsideACompletedReadCommittedScopeShouldBeCommitted()
	{
		AccessControlEntry entry = NewEntry( "VIEW" );

		using( TransactionScope scope = NewUnitOfWork( IsolationLevel.ReadCommitted ) )
		{
			using IAuthorizedDataStore dataSession = GetSession();

			await dataSession.InsertAsync( Purpose, NewObject(), User1, entry );

			scope.Complete();
		}

		using IAuthorizedDataStore checkSession = GetSession();

		Assert.True( await checkSession.AccessControlEntryExistsAsync( entry.Identifier ) );
	}

	[Fact]
	public async Task ReadInsideARepeatableReadScopeShouldWork()
	{
		NounQualifier scope = NewObject();

		using( IAuthorizedDataStore dataSession = GetSession() )
			await dataSession.InsertAsync( Purpose, scope, User1, NewEntry( "VIEW" ) );

		using( TransactionScope transactionScope = NewUnitOfWork( IsolationLevel.RepeatableRead ) )
		{
			using IAuthorizedDataStore dataSession = GetSession();

			Assert.Single( await dataSession.GetAccessControlEntryDefinitionsForActionAsync( Purpose, scope, User1, "VIEW" ) );

			transactionScope.Complete();
		}
	}

	// How long a write that should be waiting for the lock is given to finish anyway before the test decides it
	// is waiting. A store that does not lock would finish within milliseconds.
	private static readonly TimeSpan LockWaitObservation = TimeSpan.FromMilliseconds( 500 );

	[Fact]
	public async Task WriteToALockedObjectShouldWaitUntilTheLockingWriteCommits()
	{
		NounQualifier scope = NewObject();
		AccessControlEntry entry = NewEntry( "VIEW" );

		// Signalled by the second write once its lock has been granted, so that the test can tell whether that
		// write is still waiting.
		TaskCompletionSource secondWriteLocked = new ( TaskCreationOptions.RunContinuationsAsynchronously );

		Task<int> secondWrite;

		using( TransactionScope firstScope = NewUnitOfWork( IsolationLevel.ReadCommitted ) )
		{
			using IAuthorizedDataStore firstSession = GetSession();

			await firstSession.LockObjectAsync( scope );
			await firstSession.InsertAsync( Purpose, scope, User1, entry );

			// The second write runs on another thread in a transaction of its own (RequiresNew), and counts the
			// entries it sees once it holds the lock. A store may make it wait in LockObjectAsync, as PostgreSQL
			// does, or earlier, when its session begins its transaction, as SQLite does.
			secondWrite = Task.Run( async () =>
			{
				using TransactionScope secondScope = NewUnitOfWork( IsolationLevel.ReadCommitted );
				using IAuthorizedDataStore secondSession = GetSession();

				await secondSession.LockObjectAsync( scope );
				secondWriteLocked.SetResult();

				int count = ( await secondSession.GetAccessControlEntriesAsync( Purpose, scope, User1 ) ).Count();

				secondScope.Complete();

				return count;
			} );

			Task finished = await Task.WhenAny( secondWriteLocked.Task, secondWrite, Task.Delay( LockWaitObservation ) );

			// If the second write failed instead of waiting, report its exception rather than a timing failure.
			if( finished == secondWrite )
				await secondWrite;

			Assert.False( secondWriteLocked.Task.IsCompleted, "The second write took the lock the first write held." );

			firstScope.Complete();
		}

		// Once the first write has committed, the second takes the lock and sees the first write's entry.
		Assert.Equal( 1, await secondWrite );
	}
}
