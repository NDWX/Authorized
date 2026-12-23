using System;
using System.Collections.Generic;
using System.Globalization;
using IdGen;
using Xunit;

namespace Pug.Authorized.Tests;

/// <summary>
/// The generator id of <see cref="DefaultIdentifierGenerator"/> (GitHub issue #9).
/// </summary>
public class DefaultIdentifierGeneratorTests
{
	// Decodes the generator id that IdGen put into an identifier.
	private static int GeneratorIdOf( string identifier ) =>
		new IdGenerator( 0, IdGeneratorOptions.Default )
			.FromId( long.Parse( identifier, CultureInfo.InvariantCulture ) )
			.GeneratorId;

	[Fact]
	public void ParameterlessConstructorShouldUseGeneratorIdZero()
	{
		Assert.Equal( 0, GeneratorIdOf( new DefaultIdentifierGenerator().GetNext() ) );
	}

	[Theory]
	[InlineData( 0 )]
	[InlineData( 1 )]
	[InlineData( 1023 )]
	public void IdentifierShouldCarryTheGivenGeneratorId( int generatorId )
	{
		Assert.Equal( generatorId, GeneratorIdOf( new DefaultIdentifierGenerator( generatorId ).GetNext() ) );
	}

	[Fact]
	public void GeneratorsWithDifferentIdsShouldNeverProduceTheSameIdentifier()
	{
		DefaultIdentifierGenerator first = new ( 1 );
		DefaultIdentifierGenerator second = new ( 2 );

		// Many identifiers per generator, so that both produce some in the same millisecond with the same sequence
		// number; only the generator id can then tell them apart.
		HashSet<string> identifiers = new ();

		for( int i = 0; i < 10_000; i++ )
		{
			Assert.True( identifiers.Add( first.GetNext() ) );
			Assert.True( identifiers.Add( second.GetNext() ) );
		}
	}

	[Theory]
	[InlineData( -1 )]
	[InlineData( 1024 )]
	public void GeneratorIdOutOfRangeShouldBeRejected( int generatorId )
	{
		ArgumentOutOfRangeException exception =
			Assert.Throws<ArgumentOutOfRangeException>( () => new DefaultIdentifierGenerator( generatorId ) );

		Assert.Equal( "generatorId", exception.ParamName );
	}

	[Fact]
	public void MaxGeneratorsShouldMatchIdGensDefaultStructure()
	{
		Assert.Equal( 1024, DefaultIdentifierGenerator.MaxGenerators );
	}
}
