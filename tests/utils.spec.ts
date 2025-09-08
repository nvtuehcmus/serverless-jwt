import { describe, expect, test } from "vitest"
import {
    bytesToByteString,
    byteStringToBytes,
    arrayBufferToBase64String,
    base64StringToUint8Array,
    textToUint8Array,
    arrayBufferToText,
    arrayBufferToBase64Url,
    base64UrlToUint8Array,
    textToBase64Url,
    pemToBinary,
    importTextSecret
} from "../src/utils"

describe("Converters", () => {
    const testString = "serverless-jwt"
    const testByteArray = [115, 101, 114, 118, 101, 114, 108, 101, 115, 115, 45, 106, 119, 116]
    const testUint8Array = new Uint8Array(testByteArray)
    const testBase64String = "c2VydmVybGVzcy1qd3Q"
    const testArrayBuffer = testUint8Array

    describe("ByteString <-> Bytes", () => {
        test("should convert Uint8Array to byte string", () => {
            expect(bytesToByteString(testUint8Array)).toStrictEqual(testString)
        })

        test("should convert byte string to Uint8Array", () => {
            expect(byteStringToBytes(testString)).toStrictEqual(testUint8Array)
        })

        test("should handle empty input", () => {
            expect(bytesToByteString(new Uint8Array())).toBe("")
            expect(byteStringToBytes("")).toStrictEqual(new Uint8Array())
        })
    })

    describe("ArrayBuffer <-> Base64", () => {
        test("should convert ArrayBuffer to Base64 string", () => {
            expect(arrayBufferToBase64String(testArrayBuffer)).toStrictEqual(testBase64String)
        })

        test("should convert Base64 string to ArrayBuffer", () => {
            expect(base64StringToUint8Array(testBase64String)).toStrictEqual(testArrayBuffer)
        })
    })

    describe("Text <-> ArrayBuffer", () => {
        test("should convert text to ArrayBuffer", () => {
            expect(textToUint8Array(testString)).toStrictEqual(testUint8Array)
        })

        test("should convert ArrayBuffer to text", () => {
            expect(arrayBufferToText(testArrayBuffer)).toStrictEqual(testString)
        })
    })

    describe("ArrayBuffer <-> Base64Url", () => {
        test("should convert ArrayBuffer to Base64Url", () => {
            expect(arrayBufferToBase64Url(testArrayBuffer)).toStrictEqual(testBase64String)
        })

        test("should convert Base64Url to ArrayBuffer", () => {
            expect(base64UrlToUint8Array(testBase64String)).toStrictEqual(testArrayBuffer)
        })
    })

    describe("Text <-> Base64Url", () => {
        test("should convert text to Base64Url", () => {
            expect(textToBase64Url(testString)).toStrictEqual(testBase64String)
        })
    })

    describe("PEM parsing", () => {
        test("should convert PEM format to binary ArrayBuffer", () => {
            const pem = `-----BEGIN PUBLIC KEY-----\n${testBase64String}\n-----END PUBLIC KEY-----`
            expect(pemToBinary(pem)).toStrictEqual(testArrayBuffer)
        })
    })
})

describe("Imports", () => {
    describe("importTextSecret", () => {
        const testKey = "serverless-jwt"
        const testAlgorithm = { name: "HMAC", hash: { name: "SHA-256" } }
        const expectedCryptoKey = {
            type: "secret",
            extractable: true,
            algorithm: { ...testAlgorithm, length: 112 },
            usages: ["verify", "sign"],
        }

        test("should import a valid text secret as CryptoKey", async () => {

            console.log(await importTextSecret(testKey, testAlgorithm, ["verify", "sign"]),'cc')

            await expect(importTextSecret(testKey, testAlgorithm, ["verify", "sign"])).resolves.toMatchObject(expectedCryptoKey)
        })

        test("should throw error when key is empty", async () => {
            await expect(importTextSecret("", testAlgorithm, ["verify"])).rejects.toThrow()
        })
    })

    describe("importJwk", () => {
        test.todo("should import JWK and return CryptoKey")
    })

    describe("importPublicKey", () => {
        test.todo("should import PEM public key and return CryptoKey")
    })

    describe("importPrivateKey", () => {
        test.todo("should import PEM private key and return CryptoKey")
    })

    describe("importKey (generic)", () => {
        test.todo("should determine key type and import correctly")
    })
})