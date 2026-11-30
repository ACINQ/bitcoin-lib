package fr.acinq.bitcoin.scalacompat


import java.io._
import scodec.bits._

import java.nio.{ByteBuffer, ByteOrder}

/**
 * see https://en.bitcoin.it/wiki/Protocol_specification
 */

case class ByteVector32(bytes: ByteVector) {
  require(bytes.size == 32, s"size must be 32 bytes, is ${bytes.size} bytes")

  def reverse: ByteVector32 = ByteVector32(bytes.reverse)

  override def toString: String = bytes.toHex
}

object ByteVector32 {
  val Zeroes: ByteVector32 = ByteVector32(hex"0000000000000000000000000000000000000000000000000000000000000000")
  val One: ByteVector32 = ByteVector32(hex"0100000000000000000000000000000000000000000000000000000000000000")

  def fromValidHex(str: String): ByteVector32 = ByteVector32(ByteVector.fromValidHex(str))

  implicit def byteVector32toByteVector(h: ByteVector32): ByteVector = h.bytes
}

case class ByteVector64(bytes: ByteVector) {
  require(bytes.size == 64, s"size must be 64 bytes, is ${bytes.size} bytes")

  override def toString: String = bytes.toHex
}

object ByteVector64 {
  val Zeroes: ByteVector64 = ByteVector64(hex"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")

  def fromValidHex(str: String): ByteVector64 = ByteVector64(ByteVector.fromValidHex(str))

  implicit def byteVector64toByteVector(h: ByteVector64): ByteVector = h.bytes
}

object Protocol {
  /**
   * basic serialization functions
   */

  val PROTOCOL_VERSION = 70015

  def uint8(input: InputStream): Int = {
    val c = input.read()
    if (c == -1) throw new EOFException("cannot read 1 byte from input")
    c
  }

  def writeUInt8(input: Int, out: OutputStream): Unit = out.write(input & 0xff)

  // read n bytes or throw an exception
  private def readBytes(input: InputStream, n: Int): Array[Byte] = {
    val bin = new Array[Byte](n)
    var off = 0
    while (off < n) {
      val count = input.read(bin, off, n - off)
      if (count < 0) throw new EOFException(s"expected $n bytes, got $off")
      off += count
    }
    bin
  }

  def uint16(input: InputStream, order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Int =
    uint16(readBytes(input, 2), order)

  def uint16(input: Array[Byte], order: ByteOrder): Int = {
    val buffer = ByteBuffer.wrap(input).order(order)
    buffer.getShort & 0xFFFF
  }

  def writeUInt16(input: Int, out: OutputStream, order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Unit = out.write(writeUInt16(input, order).toArrayUnsafe)

  def writeUInt16(input: Int, order: ByteOrder): ByteVector = {
    val bin = new Array[Byte](2)
    val buffer = ByteBuffer.wrap(bin).order(order)
    buffer.putShort(input.toShort)
    ByteVector.view(bin)
  }

  def uint32(input: InputStream, order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Long =
    uint32(readBytes(input, 4), order)


  def uint32(input: Array[Byte], order: ByteOrder): Long = {
    val buffer = ByteBuffer.wrap(input).order(order)
    buffer.getInt() & 0xFFFFFFFFL
  }

  def uint32(input: ByteVector, order: ByteOrder): Long = {
    input.toLong(signed = false, ByteOrdering.fromJava(order))
  }

  def writeUInt32(input: Long, out: OutputStream, order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Unit = out.write(writeUInt32(input, order).toArrayUnsafe)

  def writeUInt32(input: Long, order: ByteOrder): ByteVector = {
    val bin = new Array[Byte](4)
    val buffer = ByteBuffer.wrap(bin).order(order)
    buffer.putInt((input & 0xffffffff).toInt)
    ByteVector.view(bin)
  }

  def writeUInt32(input: Long): ByteVector = writeUInt32(input, ByteOrder.LITTLE_ENDIAN)

  def uint64(input: InputStream, order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Long =
    uint64(readBytes(input, 8), order)


  def uint64(input: Array[Byte], order: ByteOrder): Long = {
    val buffer = ByteBuffer.wrap(input).order(order)
    buffer.getLong()
  }

  def writeUInt64(input: Long, out: OutputStream, order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Unit = out.write(writeUInt64(input, order).toArrayUnsafe)

  def writeUInt64(input: Long, order: ByteOrder): ByteVector = {
    val bin = new Array[Byte](8)
    val buffer = ByteBuffer.wrap(bin).order(order)
    buffer.putLong(input)
    ByteVector.view(bin)
  }
}

import Protocol._

trait BtcSerializer[T] {
  /**
   * write a message to a stream
   *
   * @param t   message
   * @param out output stream
   */
  def write(t: T, out: OutputStream, protocolVersion: Long): Unit

  def write(t: T, out: OutputStream): Unit = write(t, out, PROTOCOL_VERSION)

  /**
   * write a message to a byte array
   *
   * @param t message
   * @return a serialized message
   */
  def write(t: T, protocolVersion: Long): ByteVector = {
    val out = new ByteArrayOutputStream()
    write(t, out, protocolVersion)
    ByteVector.view(out.toByteArray)
  }

  def write(t: T): ByteVector = write(t, PROTOCOL_VERSION)

  /**
   * read a message from a stream
   *
   * @param in input stream
   * @return a deserialized message
   */
  def read(in: InputStream, protocolVersion: Long): T

  def read(in: InputStream): T = read(in, PROTOCOL_VERSION)

  /**
   * read a message from a byte array
   *
   * @param in serialized message
   * @return a deserialized message
   */
  def read(in: Array[Byte], protocolVersion: Long): T = read(new ByteArrayInputStream(in), protocolVersion)

  def read(in: Array[Byte]): T = read(in, PROTOCOL_VERSION)

  /**
   * read a message from a hex string
   *
   * @param in message binary data in hex format
   * @return a deserialized message of type T
   */
  def read(in: String, protocolVersion: Long): T = read(ByteVector.fromValidHex(in).toArrayUnsafe, protocolVersion)

  def read(in: String): T = read(in, PROTOCOL_VERSION)

  def validate(t: T): Unit = {}
}

trait BtcSerializable[T] {
  def serializer: BtcSerializer[T]
}
