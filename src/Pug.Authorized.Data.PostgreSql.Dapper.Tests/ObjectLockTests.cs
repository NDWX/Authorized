using System;
using System.Threading.Tasks;
using System.Transactions;
using Pug.Application.Security;
using Pug.Authorized.Data.Tests.Common;
using Pug.Effable;
using Xunit;

namespace Pug.Authorized.Data.PostgreSql.Dapper.Tests;

/// <summary>
/// Checks the PostgreSQL lock that <see cref="IAuthorizedDataStore.LockObjectAsync"/> takes: its key, how long
/// it is held, and that it covers exactly one scope. That a second write to the same scope waits is checked by
/// the shared contract tests.
/// </summary>
public class ObjectLockTests : IClassFixture<PostgresTestContext>
{
	private PostgresTestContext TestContext { get; }

	public ObjectLockTests( PostgresTestContext testContext )
	{
		TestContext = testContext;
	}

	// A write, as the business logic runs one: a transaction of its own at Read Committed.
	private static TransactionScope NewWrite() =>
		new ( TransactionScopeOption.RequiresNew,
			new TransactionOptions
			{
				IsolationLevel = IsolationLevel.ReadCommitted, Timeout = TransactionManager.DefaultTimeout
			},
			TransactionScopeAsyncFlowOption.Enabled );

	private static string NewDomain() => $"DOMAIN-{Guid.NewGuid():N}";

	[Fact]
	public async Task LockShouldBeHeldUnderThePrefixedKeyUntilTheTransactionEnds()
	{
		string domain = NewDomain();
		string key = $@"pug.authorized.[""{domain}"", ""DOCUMENT"", ""DOCUMENT1""]";

		using( TransactionScope scope = NewWrite() )
		{
			using IAuthorizedDataStore session = TestContext.DataStore.GetSession();

			await session.LockObjectAsync( new NounQualifier { Domain = domain, Type = "DOCUMENT", Identifier = "DOCUMENT1" } );

			Assert.True( await TestContext.AdvisoryLockIsHeldAsync( key ) );

			scope.Complete();
		}

		Assert.False( await TestContext.AdvisoryLockIsHeldAsync( key ) );
	}

	[Fact]
	public async Task NullPartsOfTheScopeShouldLockLikeEmptyStrings()
	{
		string domain = NewDomain();

		using TransactionScope scope = NewWrite();
		using IAuthorizedDataStore session = TestContext.DataStore.GetSession();

		await session.LockObjectAsync( new NounQualifier { Domain = domain, Type = null, Identifier = null } );

		Assert.True( await TestContext.AdvisoryLockIsHeldAsync( $@"pug.authorized.[""{domain}"", """", """"]" ) );
	}

	[Fact]
	public async Task LockShouldNotMakeWritesToOtherScopesWait()
	{
		string domain = NewDomain();

		using TransactionScope scope = NewWrite();
		using IAuthorizedDataStore session = TestContext.DataStore.GetSession();

		await session.LockObjectAsync( new NounQualifier { Domain = domain, Type = "DOCUMENT", Identifier = "DOCUMENT1" } );

		// Another object of the same type, the type itself, and the domain itself: none is under the lock. A
		// write that waited would wait for this scope, which never completes, so the time limit ends the test.
		NounQualifier[] others =
		{
			new () { Domain = domain, Type = "DOCUMENT", Identifier = "DOCUMENT2" },
			new () { Domain = domain, Type = "DOCUMENT", Identifier = string.Empty },
			new () { Domain = domain, Type = string.Empty, Identifier = string.Empty }
		};

		foreach( NounQualifier other in others )
		{
			await Task.Run( async () =>
			{
				using TransactionScope otherScope = NewWrite();
				using IAuthorizedDataStore otherSession = TestContext.DataStore.GetSession();

				await otherSession.LockObjectAsync( other );

				otherScope.Complete();
			} ).WaitAsync( TimeSpan.FromSeconds( 5 ) );
		}
	}
}
