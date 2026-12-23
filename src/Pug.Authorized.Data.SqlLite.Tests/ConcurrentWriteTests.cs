using System;
using System.Linq;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Data.Tests.Common;
using Xunit;

namespace Pug.Authorized.Data.SqlLite.Tests;

/// <summary>
/// Concurrent writes to one SQLite database must queue, not fail.
/// </summary>
/// <remarks>
/// Replacing a subject's entries reads them before deleting and inserting. If each write began as a DEFERRED
/// transaction, two writers could both hold a read lock and then both need the write lock; SQLite cannot grant
/// it to either, so one fails with "database is locked". The session therefore begins every write as IMMEDIATE,
/// which takes the write lock at BEGIN, so the writers wait for each other instead.
/// </remarks>
public class ConcurrentWriteTests : IClassFixture<SqliteTestContext>
{
	private SqliteTestContext TestContext { get; }

	public ConcurrentWriteTests( SqliteTestContext testContext )
	{
		TestContext = testContext;
		TestContext.SetCurrentUser( TestPrincipals.Administrator );
	}

	[Fact]
	public async Task ConcurrentReplacementsShouldAllSucceed()
	{
		NounQualifier document = new () { Domain = "DEFAULT", Type = "DOCUMENT", Identifier = "DOCUMENT1" };

		AccessControlEntryDefinition[] read =
		{
			new () { Action = "READ", Permissions = Permissions.Allowed, Context = Array.Empty<AccessControlContextEntry>() }
		};

		// a subject of its own for each writer, so that no two replacements conflict on the same entries
		Noun[] subjects = Enumerable.Range( 1, 8 )
									.Select( i => new Noun { Type = SubjectTypes.User, Identifier = $"USER{i}" } )
									.ToArray();

		await Task.WhenAll(
				subjects.Select( subject => Task.Run(
									() => TestContext.Authorized.SetAccessControlEntriesAsync(
										SqliteTestContext.Purpose, document, subject, read ) ) )
			);

		Assert.Equal( subjects.Length,
					( await TestContext.Authorized.GetAccessControlListsAsync( SqliteTestContext.Purpose, document ) ).Count );
	}
}
