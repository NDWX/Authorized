using System.Data;
using System.Text.Json;
using Dapper;

namespace Pug.Authorized.Data.PostgreSql.Dapper;

/// <summary>
/// Converts an entry's context to and from JSON text, as the SQLite provider's handler of the same name does.
/// </summary>
/// <remarks>
/// Dapper keeps one handler per type for the whole process, so when both providers are loaded the one
/// registered last is used by both. The two handlers write and read the same JSON, so either works for
/// either provider. The SQL statements cast the text parameter to <c>jsonb</c>, and Npgsql reads a
/// <c>jsonb</c> column as text, so this handler needs nothing specific to PostgreSQL.
/// </remarks>
internal class AccessControlContextEntriesTypeHandler
	: SqlMapper.TypeHandler<IEnumerable<AccessControlContextEntry>>
{
	private static readonly JsonSerializerOptions SerializerOptions = new ()
	{
		WriteIndented = false,
		PropertyNameCaseInsensitive = true
	};

	public override void SetValue( IDbDataParameter parameter, IEnumerable<AccessControlContextEntry>? value )
	{
		parameter.Value = JsonSerializer.Serialize( value, SerializerOptions );
	}

	public override IEnumerable<AccessControlContextEntry>? Parse( object value )
	{
		return DBNull.Value.Equals( value ) ?
					null :
					JsonSerializer.Deserialize<IEnumerable<AccessControlContextEntry>>(
						(string)value,
						SerializerOptions
					);
	}

	private static readonly AccessControlContextEntriesTypeHandler instance = new ();

	public static AccessControlContextEntriesTypeHandler Instance => instance;
}
