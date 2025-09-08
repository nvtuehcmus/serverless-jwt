import { describe, expect, test } from "vitest"
import jwt from "../src/index"

describe("JWT.verify()", async () => {
    const secret = "super-secret"
    const wrongSecret = "wrong-secret"

    const now = Math.floor(Date.now() / 1000)
    const offset = 30 // 30 seconds

    const validToken = await jwt.sign({ sub: "me", nbf: now - offset }, secret)
    const notYetExpiredToken = await jwt.sign({ sub: "me", exp: now + offset }, secret)
    const notYetValidToken = await jwt.sign({ sub: "me", nbf: now + offset }, secret)
    const expiredToken = await jwt.sign({ sub: "me", exp: now - offset }, secret)
    const emptyPayloadToken = await jwt.sign({}, secret)

    test("should verify a valid token", async () => {
        await expect(jwt.verify(validToken, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("should verify a token that is not yet expired", async () => {
        await expect(jwt.verify(notYetExpiredToken, secret, { throwError: true })).resolves.toBeTruthy()
    })

    test("should reject a token that is not yet valid", async () => {
        await expect(jwt.verify(notYetValidToken, secret, { throwError: true })).rejects.toThrowError("NOT_YET_VALID")
    })

    test("should reject an expired token", async () => {
        await expect(jwt.verify(expiredToken, secret, { throwError: true })).rejects.toThrowError("EXPIRED")
    })

    test("should accept an expired token when ignoreExpiration is true", async () => {
        await expect(jwt.verify(expiredToken, secret, { throwError: true, ignoreExpiration: true })).resolves.toBeTruthy()
    })

    test("should respect clockTolerance offset", async () => {
        await expect(jwt.verify(notYetValidToken, secret, { clockTolerance: offset, throwError: true })).resolves.toBeTruthy()
        await expect(jwt.verify(expiredToken, secret, { clockTolerance: offset, throwError: true })).resolves.toBeTruthy()

        await expect(jwt.verify(notYetValidToken, secret, { clockTolerance: offset - 1, throwError: true })).rejects.toThrowError("NOT_YET_VALID")
        await expect(jwt.verify(expiredToken, secret, { clockTolerance: offset - 1, throwError: true })).rejects.toThrowError("EXPIRED")
    })

    // 🔹 Extra test cases

    test("should reject token with wrong secret", async () => {
        await expect(jwt.verify(validToken, wrongSecret, { throwError: true })).rejects.toThrowError("INVALID_SIGNATURE")
    })


    test("should verify token with empty payload", async () => {
        await expect(jwt.verify(emptyPayloadToken, secret, { throwError: true })).resolves.toBeTruthy()
    })
})
