package fr.acinq.bitcoin.scalacompat

import com.google.common.io.BaseEncoding
import fr.acinq.bitcoin.Base58.Prefix
import fr.acinq.bitcoin.Base58Check
import fr.acinq.bitcoin.scalacompat.Crypto.PublicKey
import org.scalatest.FlatSpec
import scodec.bits._

class ScriptSpec extends FlatSpec {

  import ScriptSpec._

  it should "parse signature scripts" in {
    val blob = BaseEncoding.base16().lowerCase().decode("47304402202b4da291cc39faf8433911988f9f49fc5c995812ca2f94db61468839c228c3e90220628bff3ff32ec95825092fa051cba28558a981fcf59ce184b14f2e215e69106701410414b38f4be3bb9fa0f4f32b74af07152b2f2f630bc02122a491137b6c523e46f18a0d5034418966f93dfc37cc3739ef7b2007213a302b7fba161557f4ad644a1c")
    val script = Script.parse(blob)
    val Some(pk) = publicKey(script)
    val hash = Crypto.hash160(pk)
    assert(Base58Check.encode(Prefix.PubkeyAddressTestnet, hash.toArray) === "mkFQohBpy2HDXrCwyMrYL5RtfrmeiuuPY2")
  }

  it should "parse 'pay to public key' scripts" in {
    val blob = BaseEncoding.base16().lowerCase().decode("76a91433e81a941e64cda12c6a299ed322ddbdd03f8d0e88ac")
    val script = Script.parse(blob)
    assert(Script.isPay2pkh(script))
    val Some(hash) = publicKeyHash(script)
    assert(Base58Check.encode(Prefix.PubkeyAddressTestnet, hash.toArray) === "mkFQohBpy2HDXrCwyMrYL5RtfrmeiuuPY2")
  }

  it should "parse 'pay to script' scripts" in {
    val blob = BaseEncoding.base16().lowerCase().decode("a914a90003b4ddef4be46fc61e7f2167da9d234944e287")
    val script = Script.parse(blob)
    assert(Script.isPay2sh(script))
    val OP_HASH160 :: OP_PUSHDATA(scriptHash, _) :: OP_EQUAL :: Nil = script
    val multisigAddress = Base58Check.encode(Prefix.ScriptAddressTestnet, scriptHash.toArray)
    assert(multisigAddress === "2N8epCi6GwVDNYgJ7YtQ3qQ9vGQzaGu6JY4")
  }

  it should "detect 'pay to script' scripts" in {
    val script = hex"a91415727299b05b45fdaf9ac9ecf7565cfe27c3e56787"
    assert(Script.isPayToScript(script))
    assert(Script.isPay2sh(Script.parse(script)))
  }

  it should "detect 'native witness' scripts" in {
    val p2wpkh = Script.pay2wpkh(PublicKey(hex"029da12cdb5b235692b91536afefe5c91c3ab9473d8e43b533836ab456299c8871"))
    assert(Script.isPay2wpkh(p2wpkh))
    assert(Script.isNativeWitnessScript(p2wpkh))
    assert(Script.isNativeWitnessScript(Script.write(p2wpkh)))
    assert(Script.getWitnessVersion(p2wpkh) === Some(0))
    val p2wsh = Script.pay2wsh(hex"a91415727299b05b45fdaf9ac9ecf7565cfe27c3e56787")
    assert(Script.isPay2wsh(p2wsh))
    assert(Script.isNativeWitnessScript(p2wsh))
    assert(Script.isNativeWitnessScript(Script.write(p2wsh)))
    assert(Script.getWitnessVersion(p2wsh) === Some(0))
  }

  it should "encode/decode simple numbers" in {
    for (i <- -1 to 16) {
      assert(Script.decodeNumber(Script.encodeNumber(i), checkMinimalEncoding = true) === i)
    }
  }

  it should "check whether OP_PUSHDATA encodings are minimal" in {
    import OP_PUSHDATA.isMinimal

    assert(isMinimal(ByteVector.empty, 0x00))
    assert(!isMinimal(ByteVector.empty, 0x4c))
    //    assert(isMinimal(hex"05", 0x55))
    //    assert(!isMinimal(hex"05", 0x01))
    //    assert(isMinimal(hex"81", 0x4f))

    // direct pushes: 1..75 bytes
    assert(isMinimal(ByteVector.fill(20)(1), 20))
    assert(isMinimal(ByteVector.fill(75)(1), 75))
    assert(!isMinimal(ByteVector.fill(20)(1), 0x4c))

    // OP_PUSHDATA1: 76..255 bytes (this used to throw NoSuchElementException: key not found: OP_PUSHDATA1)
    for (size <- Seq(76, 80, 255)) {
      assert(isMinimal(ByteVector.fill(size)(1), 0x4c), s"size=$size")
      assert(!isMinimal(ByteVector.fill(size)(1), 0x4d), s"size=$size")
      assert(!isMinimal(ByteVector.fill(size)(1), 0x4e), s"size=$size")
    }

    // OP_PUSHDATA2: 256..65535 bytes (this used to throw NoSuchElementException: key not found: OP_PUSHDATA2)
    for (size <- Seq(256, 1000, 65535)) {
      assert(isMinimal(ByteVector.fill(size)(1), 0x4d), s"size=$size")
      assert(!isMinimal(ByteVector.fill(size)(1), 0x4c), s"size=$size")
    }

    // OP_PUSHDATA4: > 65535 bytes (returns true for any code, like bitcoin core)
    assert(isMinimal(ByteVector.fill(65536)(1), 0x4e))
    assert(isMinimal(ByteVector.fill(65536)(1), 0x4d))
  }

  it should "map OP_PUSHDATA1/2/4 to their opcodes" in {
    assert(ScriptElt.elt2code(OP_PUSHDATA1) === 0x4c)
    assert(ScriptElt.elt2code(OP_PUSHDATA2) === 0x4d)
    assert(ScriptElt.elt2code(OP_PUSHDATA4) === 0x4e)
  }

  it should "not throw when checking a 76-byte OP_RETURN script (BOLT 2 shutdown script)" in {
    // 6a 4c 4c <76 bytes>: valid OP_RETURN script with a minimal OP_PUSHDATA1, as sent by a peer in a `shutdown` message
    val script = hex"6a4c4c" ++ ByteVector.fill(76)(0x42)
    val Seq(OP_RETURN, OP_PUSHDATA(data, code)) = Script.parse(script)
    assert(data.length === 76)
    assert(code === 0x4c)
    assert(OP_PUSHDATA.isMinimal(data, code))
  }

  it should "round-trip every bitcoin-kmp opcode" in {
    (0 to 0xff).foreach { code =>
      val kmpElt = fr.acinq.bitcoin.ScriptEltMapping.code2elt.get(code)
      if (kmpElt != null) {
        val scalaElt = KotlinUtils.kmp2scala(kmpElt)
        assert(KotlinUtils.scala2kmp(scalaElt).getCode === code, s"code=$code")
      }
    }
  }

  // Native segwit programs and p2sh scripts require a *direct* push. The same data pushed with OP_PUSHDATA1/2 is
  // a legacy "anyone can spend" script, which must not be mistaken for a segwit/p2sh script (see report
  // high-non-minimal-pushdata-dropped).
  it should "not classify scripts with non-minimal pushes as native witness or p2sh scripts" in {
    val program20 = ByteVector.fill(20)(1)
    val program32 = ByteVector.fill(32)(2)
    val chainHash = Block.LivenetGenesisBlock.hash

    // (name, minimal script, non-minimal variants, expected witness version)
    val cases: Seq[(String, ByteVector, Seq[ByteVector], Option[Int])] = Seq(
      ("p2wpkh", hex"0014" ++ program20, Seq(hex"004c14" ++ program20, hex"004d1400" ++ program20, hex"004e14000000" ++ program20), Some(0)),
      ("p2wsh", hex"0020" ++ program32, Seq(hex"004c20" ++ program32, hex"004d2000" ++ program32), Some(0)),
      ("p2tr", hex"5120" ++ program32, Seq(hex"514c20" ++ program32, hex"514d2000" ++ program32), Some(1)),
    )
    cases.foreach { case (name, minimal, nonMinimal, version) =>
      // sanity check: the minimal encoding is recognized
      assert(Script.isNativeWitnessScript(minimal), s"$name minimal")
      assert(Script.getWitnessVersion(minimal) === version, s"$name minimal")
      assert(computeScriptAddress(chainHash, minimal).isRight, s"$name minimal")
      nonMinimal.foreach { script =>
        assert(!Script.isNativeWitnessScript(script), s"$name non-minimal ${script.toHex}")
        assert(Script.getWitnessVersion(script).isEmpty, s"$name non-minimal ${script.toHex}")
        assert(computeScriptAddress(chainHash, script).isLeft, s"$name non-minimal ${script.toHex}")
      }
    }

    // p2sh
    val p2sh = hex"a914" ++ program20 ++ hex"87"
    assert(Script.isPayToScript(p2sh))
    assert(computeScriptAddress(chainHash, p2sh).isRight)
    Seq(hex"a94c14" ++ program20 ++ hex"87", hex"a94d1400" ++ program20 ++ hex"87").foreach { script =>
      assert(!Script.isPayToScript(script), script.toHex)
      assert(computeScriptAddress(chainHash, script).isLeft, script.toHex)
    }
  }

  it should "preserve the encoding of pushes when serializing a parsed script" in {
    val scripts = Seq(
      hex"004c14" ++ ByteVector.fill(20)(1), // OP_PUSHDATA1 for a 20 bytes push
      hex"004d1400" ++ ByteVector.fill(20)(1), // OP_PUSHDATA2 for a 20 bytes push
      hex"004e14000000" ++ ByteVector.fill(20)(1), // OP_PUSHDATA4 for a 20 bytes push
      hex"6a4c4c" ++ ByteVector.fill(76)(0x42), // minimal OP_PUSHDATA1
      hex"6a4d0001" ++ ByteVector.fill(256)(0x42), // minimal OP_PUSHDATA2
      hex"6a14" ++ ByteVector.fill(20)(1), // direct push
    )
    scripts.foreach { script => assert(Script.write(Script.parse(script)) === script, script.toHex) }
  }

  it should "use the minimal opcode when creating an OP_PUSHDATA" in {
    // (size, expected opcode)
    Seq(2 -> 2, 75 -> 75, 76 -> 0x4c, 80 -> 0x4c, 254 -> 0x4c, 255 -> 0x4c, 256 -> 0x4d, 1000 -> 0x4d, 65535 -> 0x4d, 65536 -> 0x4e).foreach { case (size, expectedCode) =>
      val data = ByteVector.fill(size)(0x42)
      val push = OP_PUSHDATA(data)
      assert(push.code === expectedCode, s"size=$size")
      assert(OP_PUSHDATA.isMinimal(push.data, push.code), s"size=$size")
    }

    // and the serialized form must carry that minimal encoding
    assert(Script.write(Seq(OP_PUSHDATA(ByteVector.fill(75)(0x42)))).take(1) === hex"4b")
    assert(Script.write(Seq(OP_PUSHDATA(ByteVector.fill(255)(0x42)))).take(2) === hex"4cff")
    assert(Script.write(Seq(OP_PUSHDATA(ByteVector.fill(256)(0x42)))).take(3) === hex"4d0001")
    assert(Script.write(Seq(OP_PUSHDATA(ByteVector.fill(65535)(0x42)))).take(3) === hex"4dffff")
  }

  it should "not throw on malformed or unusual scripts" in {
    Seq(hex"bb", hex"fe", hex"1400", hex"4c", hex"4d01", hex"6a04deadbeef", hex"").foreach {
      script =>
        assert(!Script.isNativeWitnessScript(script), script.toHex)
        assert(Script.getWitnessVersion(script).isEmpty, script.toHex)
        assert(Script.pay2trOutputKey(script).isEmpty, script.toHex)
        assert(computeScriptAddress(Block.LivenetGenesisBlock.hash, script).isLeft, script.toHex)
    }
  }
}

object ScriptSpec {
  /**
   * extract a public key hash from a public key script
   *
   * @param script public key script
   * @return the public key hash wrapped in the script
   */
  def publicKeyHash(script: List[ScriptElt]): Option[ByteVector] = script match {
    case OP_DUP :: OP_HASH160 :: OP_PUSHDATA(data, _) :: OP_EQUALVERIFY :: OP_CHECKSIG :: OP_NOP :: Nil => Some(data) // non standard pay to pubkey...
    case OP_DUP :: OP_HASH160 :: OP_PUSHDATA(data, _) :: OP_EQUALVERIFY :: OP_CHECKSIG :: Nil => Some(data) // standard pay to pubkey
    case OP_HASH160 :: OP_PUSHDATA(data, _) :: OP_EQUAL :: Nil if data.size == 20 => Some(data) // standard pay to script
    case _ => None
  }

  def publicKeyHash(script: ByteVector): Option[ByteVector] = publicKeyHash(Script.parse(script))

  /**
   * extract a public key from a signature script
   *
   * @param script signature script
   * @return the public key wrapped in the script
   */
  def publicKey(script: List[ScriptElt]): Option[ByteVector] = script match {
    case OP_PUSHDATA(data1, _) :: OP_PUSHDATA(data2, _) :: Nil if data1.length > 2 && data2.length > 2 => Some(data2)
    case OP_PUSHDATA(data, _) :: OP_CHECKSIG :: Nil => Some(data)
    case _ => None
  }
}
