using System;
using System.Threading.Tasks;
using Pug.Application.Security;
using Pug.Authorized.Data.Tests.Common;
using Pug.Effable;
using Xunit;

namespace Pug.Authorized.Data.PostgreSql.Dapper.Tests;

/// <summary>
/// Checks how timestamps are stored, as the provider's documentation describes: as <c>timestamptz</c>,
/// which keeps microseconds, and returned in UTC.
/// </summary>
public class TimestampTests : IClassFixture<PostgresTestContext>
{
	private static readonly Noun User1 = new () { Type = SubjectTypes.User, Identifier = "USER1" };

	private PostgresTestContext TestContext { get; }

	public TimestampTests( PostgresTestContext testContext )
	{
		TestContext = testContext;
	}

	[Fact]
	public async Task TimestampsShouldBeReturnedInUtcToTheMicrosecond()
	{
		NounQualifier scope = new () { Domain = "DEFAULT", Type = "OBJECT", Identifier = "OBJECT1" };

		// local time with a 100-nanosecond digit, which timestamptz does not keep
		DateTime registered = new DateTime( 2026, 1, 2, 3, 4, 5, DateTimeKind.Local ).AddTicks( 1234567 );
		DateTime updated = registered.AddHours( 1 ).ToUniversalTime();

		AccessControlEntry entry = new ()
		{
			Identifier = TestContext.GenerateNewIdentifier(),
			Definition = new AccessControlEntryDefinition
			{
				Action = "VIEW",
				Permissions = Permissions.Allowed,
				Context = Array.Empty<AccessControlContextEntry>()
			},
			Registration = new ActionContext<Reference>
			{
				Actor = new Reference { Type = "USER", Identifier = "ADMINISTRATOR" },
				Timestamp = registered
			},
			LastUpdate = new ActionContext<Reference>
			{
				Actor = new Reference { Type = "USER", Identifier = "ADMINISTRATOR" },
				Timestamp = updated
			}
		};

		using AuthorizationDataSession dataSession = TestContext.DataStore.GetSession();

		await dataSession.InsertAsync( PostgresTestContext.Purpose, scope, User1, entry );

		AccessControlEntry stored = Assert.Single(
				await dataSession.GetAccessControlEntriesAsync( PostgresTestContext.Purpose, scope, User1 ) );

		Assert.Equal( DateTimeKind.Utc, stored.Registration.Timestamp.Kind );
		Assert.Equal( TruncateToMicroseconds( registered.ToUniversalTime() ), stored.Registration.Timestamp );

		Assert.Equal( DateTimeKind.Utc, stored.LastUpdate.Timestamp.Kind );
		Assert.Equal( TruncateToMicroseconds( updated ), stored.LastUpdate.Timestamp );
	}

	private static DateTime TruncateToMicroseconds( DateTime utc ) =>
		new ( utc.Ticks - utc.Ticks % 10, DateTimeKind.Utc );
}
