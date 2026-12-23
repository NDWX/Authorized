using System.Globalization;
using IdGen;

namespace Pug.Authorized;

/// <summary>
/// Generates access control entry identifiers with IdGen: each identifier combines a timestamp, a generator id and a
/// sequence number.
/// </summary>
/// <remarks>
/// Identifiers are unique only among generators with different generator ids. Every process, and every instance in one
/// process, that writes entries to the same data store needs its own generator id; two with the same id can produce the
/// same identifier in the same millisecond, and the write that receives it then fails.
/// </remarks>
public class DefaultIdentifierGenerator : IdentifierGenerator
{
	/// <summary>
	/// The number of generator ids available: valid ids are 0 to <see cref="MaxGenerators"/> - 1.
	/// </summary>
	public static readonly long MaxGenerators = IdGeneratorOptions.Default.IdStructure.MaxGenerators;

	private readonly IIdGenerator<long> _generator;

	/// <summary>
	/// Creates a generator with generator id 0. Use this only when a single instance in a single process writes entries
	/// to the data store.
	/// </summary>
	public DefaultIdentifierGenerator() : this( 0 )
	{
	}

	/// <summary>
	/// Creates a generator with the given generator id.
	/// </summary>
	/// <param name="generatorId">
	/// The generator id, from 0 to <see cref="MaxGenerators"/> - 1, unique among all generators writing entries to the
	/// same data store.
	/// </param>
	/// <exception cref="ArgumentOutOfRangeException">
	/// <paramref name="generatorId"/> is negative, or not less than <see cref="MaxGenerators"/>.
	/// </exception>
	public DefaultIdentifierGenerator( int generatorId )
	{
		if( generatorId < 0 || generatorId >= MaxGenerators )
			throw new ArgumentOutOfRangeException( nameof(generatorId), generatorId,
													$"The generator id must be from 0 to {MaxGenerators - 1}." );

		_generator = new IdGenerator( generatorId, IdGeneratorOptions.Default );
	}

	public string GetNext()
	{
		return _generator.CreateId().ToString( CultureInfo.InvariantCulture );
	}
}
