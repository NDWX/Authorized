using System.Data;
using System.Data.Common;
using System.Data.SQLite;
using System.Transactions;
using Pug.Application.Data;

namespace Pug.Authorize.Data.SqlLite;

public class AuthorizationDataStore : ApplicationData<AuthorizationDataSession>
{
	public AuthorizationDataStore( string location, DbProviderFactory dataProvider )
		: base( WithoutAutomaticEnlistment( location ), dataProvider )
	{
	}

	// System.Data.SQLite enlists a connection in the ambient transaction when it opens, beginning a deferred
	// transaction at Read Committed and an IMMEDIATE one at Serializable, and refuses to open at Repeatable Read,
	// the level the business logic reads at. The session enlists itself instead (see AuthorizationDataSession),
	// choosing DEFERRED for a read and IMMEDIATE for a write, so the library's own enlistment is turned off
	// whatever the connection string says.
	private static string WithoutAutomaticEnlistment( string location ) =>
		new SQLiteConnectionStringBuilder( location ) { Enlist = false }.ConnectionString;

	// A session created inside a unit of work's scope enlists in that scope itself.
	protected override AuthorizationDataSession CreateApplicationDataSession( IDbConnection databaseSession,
																			DbProviderFactory dataAccessProvider )
	{
		AuthorizationDataSession session = new ( databaseSession );

		if( Transaction.Current is not null )
			session.EnlistInAmbientTransaction( Transaction.Current );

		return session;
	}

	private const string CreateTableScript =
		@"create table authorizations(
    					identifier text not null,
    					domain text not null,
    					purpose text not null,
    					objectType text not null,
    					objectIdentifier text not null,
    					subjectType text not null,
    					subjectIdentifier text not null,
    					action text not null,
    					context text not null,
    					permissions text not null,
    					registrationTimestamp integer not null,
    					registrantType text not null,
    					registrantIdentifier text not null,
    					lastUpdateTimestamp integer,
    					lastUpdaterType text not null default '',
    					lastUpdaterIdentifier text not null default '',
    					constraint authorization_pk primary key (identifier) on conflict fail,
    					constraint authorization_object_subject_action_uq unique (domain, purpose, objectType, objectIdentifier, subjectType, subjectIdentifier, action) on conflict fail
    				);";

	private const string DropTableScript = "drop table authorizations;";

	// Version 1.1.0 of this store handed the last-update DateTime to System.Data.SQLite as it was, because Dapper
	// does not pass a DateTime parameter through a type handler, so the column holds text such as
	// '2026-12-23 01:02:03.1234567Z' (UTC, with up to seven fraction digits and no fraction when it is zero).
	// The store now writes DateTime.ToBinary() and reads with DateTime.FromBinary(), so this script rewrites the
	// text as that number: the ticks since 0001-01-01, plus 2^62, the flag ToBinary() sets for a UTC value.
	//  - The whole seconds come from the first 19 characters only, because strftime rounds a fraction such as
	//    .9999999 up into the next second.
	//  - 62135596800 is the number of seconds from 0001-01-01 to the Unix epoch.
	//  - The fraction is padded to seven digits, so '.5' becomes 5000000 ticks.
	// A row is changed only if its value is text that ends in 'Z' and parses as a date, so running the script again,
	// or on a database created by this version, changes nothing.
	private const string ConvertTextLastUpdateTimestampsScript =
		@"update authorizations
			set lastUpdateTimestamp =
				( cast( strftime( '%s', substr( lastUpdateTimestamp, 1, 19 ) ) as integer ) + 62135596800 ) * 10000000
				+ case when instr( lastUpdateTimestamp, '.' ) = 0 then 0
					   else cast( substr( rtrim( substr( lastUpdateTimestamp, instr( lastUpdateTimestamp, '.' ) + 1 ), 'Z' ) || '0000000', 1, 7 ) as integer )
				  end
				+ 4611686018427387904
			where typeof( lastUpdateTimestamp ) = 'text' and lastUpdateTimestamp like '%Z'
				and strftime( '%s', substr( lastUpdateTimestamp, 1, 19 ) ) is not null;";

	/// <remarks>
	/// <list type="bullet">
	///		<item>Version 1 creates the <c>authorizations</c> table, as <see cref="Create"/> does.</item>
	///		<item>
	///			Version 2 converts the last-update timestamps that version 1.1.0 of this store wrote as text into the
	///			number it now writes. Run it once on a database created before this version; it changes nothing on any
	///			other database. It has no rollback script, because version 1.1.0 reads the converted numbers correctly.
	///		</item>
	/// </list>
	/// </remarks>
	protected override IEnumerable<SchemaVersion> InitializeUpgradeScripts()
	{
		return new[]
		{
			new SchemaVersion(
				1,
				new[]
				{
					new UpgradeScript(
						"create-authorizations",
						"Creates the authorizations table.",
						CreateTableScript,
						DropTableScript
					)
				}
			),
			new SchemaVersion(
				2,
				new[]
				{
					new UpgradeScript(
						"convert-text-last-update-timestamps",
						"Converts the last-update timestamps that version 1.1.0 wrote as text into the number this version writes.",
						ConvertTextLastUpdateTimestampsScript,
						string.Empty
					)
				}
			)
		};
	}

	public static void Create( string path )
	{
		path = Environment.ExpandEnvironmentVariables( path );

		path = Path.GetFullPath( path );

		if( File.Exists( path ) )
			throw new ArgumentException( "Specified file already exists.", nameof(path) );

		CommandInfo command = new (
			CreateTableScript, CommandType.Text, Array.Empty<IDbDataParameter>(), CommandBehavior.CloseConnection, 10 );

		using SQLiteConnection connection = new ( $"Data Source={path}" );

		connection.Open();
		connection.Execute( command );
	}
}