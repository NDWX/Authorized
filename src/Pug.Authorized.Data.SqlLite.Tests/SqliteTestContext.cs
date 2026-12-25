using System;
using System.Data.SQLite;
using System.IO;
using System.Threading.Tasks;
using Pug.Authorize.Data.SqlLite;
using Pug.Authorized.Data.Tests.Common;

namespace Pug.Authorized.Data.SqlLite.Tests;

/// <summary>
/// Gives one test class a SQLite database file of its own, in the temporary folder, deleted when the class's
/// tests have finished.
/// </summary>
public sealed class SqliteTestContext : DataStoreTestContext<AuthorizationDataStore>
{
	private string _location = string.Empty;

	protected override Task<AuthorizationDataStore> CreateDataStoreAsync()
	{
		_location = Path.Combine( Path.GetTempPath(), $"pug-authorized-{Guid.NewGuid():N}.sqlite" );

		AuthorizationDataStore.Create( _location );

		return Task.FromResult( new AuthorizationDataStore( $"data source={_location}", SQLiteFactory.Instance ) );
	}

	protected override Task DeleteDataStoreAsync()
	{
		File.Delete( _location );

		return Task.CompletedTask;
	}
}
