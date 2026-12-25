package com.athena.server.crypto

import java.io.ByteArrayOutputStream

/** A key, ciphertext or signature that can't be used: wrong length, wrong algorithm or a failed check. */
class HybridCryptoException(message: String) : RuntimeException(message)

/**
 * Builds the exact bytes that get hashed or signed. Every field that can vary in length is written after its length,
 * and an absent field looks different from an empty one, so two different records can never encode to the same bytes.
 */
internal class FieldWriter(label: String) {
    private val out = ByteArrayOutputStream()

    init {
        text(label)
    }

    fun long(value: Long) = apply { for (shift in 56 downTo 0 step 8) out.write((value ushr shift).toInt()) }

    fun bytes(value: ByteArray) = apply {
        long(value.size.toLong())
        out.write(value, 0, value.size)
    }

    fun text(value: String) = bytes(value.toByteArray(Charsets.UTF_8))

    fun optionalLong(value: Long?) = apply {
        out.write(if (value == null) 0 else 1)
        if (value != null) long(value)
    }

    fun optionalText(value: String?) = apply {
        out.write(if (value == null) 0 else 1)
        if (value != null) text(value)
    }

    fun toByteArray(): ByteArray = out.toByteArray()
}
