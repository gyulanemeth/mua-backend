import { describe, test, expect, beforeAll, afterEach, beforeEach, afterAll, vi } from 'vitest'
import createApiServer from 'express-async-api'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import mongoose from 'mongoose'
import request from 'supertest'
import passport from 'passport'

import createMongooseMemoryServer from 'mongoose-memory'

import login from './login.js'
import { encrypt } from '../helpers/decryptEncryptHandler.js'

import mfa from '../helpers/mfa.js'
import captcha from '../helpers/captcha.js'

const mongooseMemoryServer = createMongooseMemoryServer(mongoose)

const AccountTestModel = mongoose.model('AccountTest', new mongoose.Schema({
  name: { type: String },
  urlFriendlyName: { type: String, unique: true },
  logo: { type: String }
}, { timestamps: true }))

const UserProjectAccessSchema = new mongoose.Schema({
  projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', required: true },
  permission: { type: String, enum: ['viewer', 'editor'], required: true }
}, { _id: false })

const UserTestModel = mongoose.model('UserTest', new mongoose.Schema({
  name: { type: String },
  email: { type: String, lowercase: true, required: true, match: /.+[\\@].+\..+/ },
  password: { type: String },
  role: { type: String, default: 'user', enum: ['user', 'admin', 'client'] },
  projectsAccess: { type: [UserProjectAccessSchema], default: [] },
  accountId: { type: mongoose.Schema.Types.ObjectId, ref: 'Account', required: true },
  profilePicture: { type: String },
  googleProfileId: { type: String },
  microsoftProfileId: { type: String },
  githubProfileId: { type: String },
  verified: { type: Boolean, default: false },
  twoFactor: {
    enabled: { type: Boolean, default: false },
    secret: { type: String },
    recoverySecret: { type: String }
  }
}, { timestamps: true }))

const SystemAdminTestModel = mongoose.model('SystemAdminTest', new mongoose.Schema({
  name: { type: String },
  email: { type: String, lowercase: true, required: true, match: /.+[\\@].+\..+/, unique: true },
  password: { type: String },
  profilePicture: { type: String },
  twoFactor: {
    enabled: { type: Boolean, default: false },
    secret: { type: String },
    recoverySecret: { type: String }
  }
}, { timestamps: true }))

describe('Accounts login test ', () => {
  let app
  let secrets
  beforeAll(async () => {
    await mongooseMemoryServer.start()
    await mongooseMemoryServer.connect('test-db')
    process.env.NODE_ENV = 'development'
    process.env.NODE_NAME = 'appName'
    process.env.ENCRYPTION_SECRET_KEY = 'test123'
    process.env.SECRETS = 'verylongsecret1 verylongsecret2'
    process.env.APP_URL = 'http://app.emailfox.link/'
    process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL = 'http://app.emailfox.link/v1/send-transactional'
    process.env.BLUEFOX_API_KEY = '<your_bluefox_api_key>'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FORGOT_PASSWORD = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_INVITATION = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_SELECT = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_MAGIC_LINK = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_CODE = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_VERIFY_EMAIL = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_VERIFY_EMAIL = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_FORGOT_PASSWORD = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_INVITATION = '123123'
    process.env.TEST_STATIC_SERVER_URL = 'http://localhost:10007/'
    process.env.CDN_BASE_URL = 'http://localhost:10007/'
    process.env.AWS_BUCKET_PATH = './tmp/'
    process.env.AWS_BUCKET_NAME = 'bluefox'
    process.env.AWS_FOLDER_NAME = 'mua-accounts'
    process.env.AWS_REGION = '<your_aws_region>'
    process.env.AWS_ACCESS_KEY_ID = '<your_aws_access_key_id>'
    process.env.AWS_SECRET_ACCESS_KEY = '<your_aws_secret_access_key>'
    process.env.ALPHA_MODE = 'false'
    process.env.MAX_FILE_SIZE = '5242880'
    secrets = process.env.SECRETS.split(' ')
    app = createApiServer((e) => {
      if (e.code === 'LIMIT_FILE_SIZE') {
        return {
          status: 413,
          error: {
            name: 'PAYLOAD_TOO_LARGE',
            message: 'File size limit exceeded. Maximum file size allowed is ' + (Number(20000) / (1024 * 1024)).toFixed(2) + 'mb'
          }
        }
      }
      return {
        status: e.status,
        error: {
          name: e.name,
          message: e.message
        }
      }
    }, () => { })
    login({ apiServer: app, UserModel: UserTestModel, AccountModel: AccountTestModel, SystemAdminModel: SystemAdminTestModel })
    app = app._expressServer
  })

  afterEach(async () => {
    await mongooseMemoryServer.purge()
  })

  afterAll(async () => {
    await mongooseMemoryServer.disconnect()
    await mongooseMemoryServer.stop()
  })

  test('login with valid password ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password' })

    expect(res.body.status).toBe(200)
  })

  test('unverified user login with valid password ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password' })

    expect(res.body.status).toBe(405)
    await fetchSpy.mockRestore()
  })

  test('unverified user resend email error ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ error: { name: 'error', message: 'error test' }, status: 400 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password' })

    expect(res.body.status).toBe(400)
    await fetchSpy.mockRestore()
  })

  test('success login with urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, account: { urlFriendlyName: 'urlFriendlyName1' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password', email: user1.email })

    expect(res.body.status).toBe(200)
  })

  test('success login with 2fa', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password', email: user1.email })

    expect(res.body.status).toBe(200)
    expect(res.body.result.twoFactorLoginToken).toBeDefined()
  })

  test('success login 2fa with urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .send({ password: 'user1Password', email: user1.email })

    expect(res.body.status).toBe(200)
    expect(res.body.result.twoFactorLoginToken).toBeDefined()
  })

  test('success mfa-login', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return true
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true, password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1._id }, account: { _id: account1._id } }, secrets[0])
    const res = await request(app)
      .post('/v1/accounts/mfa-login')
      .set('authorization', 'Bearer ' + token)
      .send({ code: '123123' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.loginToken).toBeDefined()
    await mfaSpy.mockRestore()
  })

  test('success mfa-login', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return true
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true, password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('twoFactorRecoverySecretTest') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1._id }, account: { _id: account1._id } }, secrets[0])
    const res = await request(app)
      .post('/v1/accounts/mfa-login')
      .set('authorization', 'Bearer ' + token)
      .send({ recoveryCode: 'twoFactorRecoverySecretTest' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.loginToken).toBeDefined()
    await mfaSpy.mockRestore()
  })

  test('error invalid code mfa-login', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return false
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true, password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1._id }, account: { _id: account1._id } }, secrets[0])
    const res = await request(app)
      .post('/v1/accounts/mfa-login')
      .set('authorization', 'Bearer ' + token)
      .send({ code: '123123' })

    expect(res.body.status).toBe(401)
    expect(res.body.error.message).toBe('Invalid 2FA Code')
    await mfaSpy.mockRestore()
  })

  test('success login with urlFriendlyName to client account ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({
      email: 'user1@gmail.com',
      name: 'user1',
      password: hash1,
      accountId: account1._id,
      verified: true,
      role: 'client',
      projectsAccess: [{
        projectId: mongoose.Types.ObjectId(),
        permission: 'editor'
      }]
    })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, account: { urlFriendlyName: 'urlFriendlyName1' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password', email: user1.email })

    expect(res.body.status).toBe(200)
  })

  test('unverified user login client with urlFriendlyName  ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({
      email: 'user1@gmail.com',
      name: 'user1',
      password: hash1,
      accountId: account1._id,
      role: 'client',
      projectsAccess: [{
        projectId: mongoose.Types.ObjectId(),
        permission: 'editor'
      }]
    })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, account: { urlFriendlyName: 'urlFriendlyName1' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password', email: user1.email })

    expect(res.body.status).toBe(405)
    await fetchSpy.mockRestore()
  })

  test('unverified user login with urlFriendlyName  ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id, verified: true })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, account: { urlFriendlyName: 'urlFriendlyName1' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password', email: user1.email })

    expect(res.body.status).toBe(405)
    await fetchSpy.mockRestore()
  })

  test('error login with urlFriendlyName unexist urlFriendlyName  ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, account: { urlFriendlyName: 'urlFriendlyName1' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .set('authorization', 'Bearer ' + token)
      .send({})

    expect(res.body.status).toBe(401)
  })

  test('login with urlFriendlyName wrong password ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, account: { urlFriendlyName: 'urlFriendlyName1' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user4Password', email: user1.email })

    expect(res.body.status).toBe(401)
  })

  test('login with Wrong password', async () => {
    const account1 = new AccountTestModel({ name: 'account_example', urlFriendlyName: 'urlFriendlyName_example' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user2Password' })

    expect(res.statusCode).toBe(401)
  })

  test('login with Wrong header', async () => {
    const account1 = new AccountTestModel({ name: 'account_example', urlFriendlyName: 'urlFriendlyName_example' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password' })

    expect(res.statusCode).toBe(403)
  })

  test('login without header account', async () => {
    const account1 = new AccountTestModel({ name: 'account_example', urlFriendlyName: 'urlFriendlyName_example' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login')
      .send({ password: 'user1Password' })

    expect(res.body.status).toBe(401)
  })

  test('login with unexist account', async () => {
    const account1 = new AccountTestModel({ name: 'account_example', urlFriendlyName: 'urlFriendlyName_example' })
    await account1.save()

    const account2 = new AccountTestModel({ name: 'account_example', urlFriendlyName: 'urlFriendlyName_example' })

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'login;', user: { email: user1.email } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account2._id + '/login')
      .set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password' })

    expect(res.body.status).toBe(403)
  })

  test('login get accounts with valid email ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(201)
    await fetchSpy.mockRestore()
  })

  test('error fetch', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ error: { name: 'error', message: 'error test' }, status: 400 })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(400)
    await fetchSpy.mockRestore()
  })

  test('login get accounts with unknown email returns the same success ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      json: () => Promise.resolve({ success: true })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: 'wrongTest@gmail.com', turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(201)
    expect(res.body.result).toEqual({ success: true })
    await fetchSpy.mockRestore()
  })

  test('login get accounts with invalid turnstile token returns 400', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      json: () => Promise.resolve({ success: false })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: 'user1@gmail.com', turnstileToken: 'invalid-turnstile-token' })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Security check failed. Please try again.')
    await fetchSpy.mockRestore()
  })

  test('login get accounts with valid captcha ', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, captchaText: captchaData.text, captchaProbe: captchaData.probe })

    expect(res.body.status).toBe(201)
    await fetchSpy.mockRestore()
  })

  test('login get accounts with invalid captcha returns 400', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, captchaText: 'wrong', captchaProbe: captchaData.probe })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Invalid CAPTCHA. Please try again.')
  })

  test('login with multiple accounts sends select account email', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()
    const user2 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1acc2', password: hash1, accountId: account2._id, verified: true })
    await user2.save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(201)
    expect(res.body.result.success).toBe(true)
    expect(res.body.result.singleAccount).toBeUndefined()
    await fetchSpy.mockRestore()
  })

  test('login with single account sends magic link directly', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(201)
    expect(res.body.result.singleAccount).toBe(true)
    fetchSpy.mockRestore()
  })

  test('login with single account fetch error', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ error: { name: 'error', message: 'email error' }, status: 400 })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: user1.email, turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(400)
    fetchSpy.mockRestore()
  })

  test('verify magic link returns loginToken', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const token = jwt.sign({ type: 'magic-link', user: { _id: user1._id, email: user1.email }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/magic-link/verify')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.loginToken).toBeDefined()
  })

  test('verify magic link with 2fa enabled returns twoFactorLoginToken', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'magic-link', user: { _id: user1._id, email: user1.email }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/magic-link/verify')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.twoFactorLoginToken).toBeDefined()
  })

  test('verify magic link with wrong account id returns 401', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const token = jwt.sign({ type: 'magic-link', user: { _id: user1._id, email: user1.email }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account2._id + '/login/magic-link/verify')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(401)
  })

  test('verify magic link with user not found returns 401', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'magic-link', user: { _id: new mongoose.Types.ObjectId(), email: 'notfound@gmail.com' }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/magic-link/verify')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(401)
  })

  test('verify magic link with unverified user sends registration email and returns 405', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: false })
    await user1.save()

    const token = jwt.sign({ type: 'magic-link', user: { _id: user1._id, email: user1.email }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/magic-link/verify')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(405)
    fetchSpy.mockRestore()
  })

  test('send magic link with urlFriendlyName success', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name/magic-link')
      .send({ email: user1.email, turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(201)
    expect(res.body.result.success).toBe(true)
    fetchSpy.mockRestore()
  })

  test('send magic link with unknown urlFriendlyName returns the same success', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      json: () => Promise.resolve({ success: true })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const res = await request(app)
      .post('/v1/accounts/doesNotExist/login/url-friendly-name/magic-link')
      .send({ email: 'notfound@gmail.com', turnstileToken: 'valid-turnstile-token' })

    await fetchSpy.mockRestore()
    expect(res.body.status).toBe(201)
    expect(res.body.result).toEqual({ success: true })
  })

  test('send magic link with urlFriendlyName unknown email returns the same success', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      json: () => Promise.resolve({ success: true })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name/magic-link')
      .send({ email: 'notfound@gmail.com', turnstileToken: 'valid-turnstile-token' })

    expect(res.body.status).toBe(201)
    expect(res.body.result).toEqual({ success: true })
    await fetchSpy.mockRestore()
  })

  test('send magic link with urlFriendlyName invalid turnstile token returns 400', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      json: () => Promise.resolve({ success: false })
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name/magic-link')
      .send({ email: user1.email, turnstileToken: 'invalid-turnstile-token' })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Security check failed. Please try again.')
    await fetchSpy.mockRestore()
  })

  test('send magic link with urlFriendlyName valid captcha', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name/magic-link')
      .send({ email: user1.email, captchaText: captchaData.text, captchaProbe: captchaData.probe })

    expect(res.body.status).toBe(201)
    expect(res.body.result.success).toBe(true)
    fetchSpy.mockRestore()
  })

  test('send magic link with urlFriendlyName invalid captcha returns 400', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name/magic-link')
      .send({ email: user1.email, captchaText: 'wrong', captchaProbe: captchaData.probe })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Invalid CAPTCHA. Please try again.')
  })

  test('login select returns loginToken', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, accounts: [{ _id: account1._id }] }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/select')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.loginToken).toBeDefined()
  })

  test('login select with 2fa enabled returns twoFactorLoginToken', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, accounts: [{ _id: account1._id }] }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/select')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.twoFactorLoginToken).toBeDefined()
  })

  test('login select with no accounts in token returns 401', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'login', user: { email: 'user1@gmail.com' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/select')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(401)
  })

  test('login select with account not in token returns 401', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const token = jwt.sign({ type: 'login', user: { email: 'user1@gmail.com' }, accounts: [{ _id: account1._id }] }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account2._id + '/login/select')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(401)
  })

  test('login select with user not found returns 401', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'login', user: { email: 'notfound@gmail.com' }, accounts: [{ _id: account1._id }] }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/select')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(401)
  })

  test('login select with unverified user sends registration email and returns 405', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: false })
    await user1.save()

    const token = jwt.sign({ type: 'login', user: { email: user1.email }, accounts: [{ _id: account1._id }] }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/login/select')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(405)
    fetchSpy.mockRestore()
  })
})

describe('System admin login test ', () => {
  let app
  let secrets
  beforeAll(async () => {
    await mongooseMemoryServer.start()
    await mongooseMemoryServer.connect('test-db')
    process.env.NODE_ENV = 'development'
    process.env.SECRETS = 'verylongsecret1 verylongsecret2'
    process.env.APP_URL = 'http://app.emailfox.link/'
    process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL = 'http://app.emailfox.link/v1/send-transactional'
    process.env.BLUEFOX_API_KEY = '<your_bluefox_api_key>'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FORGOT_PASSWORD = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_INVITATION = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_SELECT = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_VERIFY_EMAIL = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_VERIFY_EMAIL = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_FORGOT_PASSWORD = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_INVITATION = '123123'
    process.env.TEST_STATIC_SERVER_URL = 'http://localhost:10007/'
    process.env.CDN_BASE_URL = 'http://localhost:10007/'
    process.env.AWS_BUCKET_PATH = './tmp/'
    process.env.AWS_BUCKET_NAME = 'bluefox'
    process.env.AWS_FOLDER_NAME = 'mua-accounts'
    process.env.AWS_REGION = '<your_aws_region>'
    process.env.AWS_ACCESS_KEY_ID = '<your_aws_access_key_id>'
    process.env.AWS_SECRET_ACCESS_KEY = '<your_aws_secret_access_key>'
    process.env.ALPHA_MODE = 'false'
    process.env.MAX_FILE_SIZE = '5242880'
    secrets = process.env.SECRETS.split(' ')
    app = createApiServer((e) => {
      if (e.code === 'LIMIT_FILE_SIZE') {
        return {
          status: 413,
          error: {
            name: 'PAYLOAD_TOO_LARGE',
            message: 'File size limit exceeded. Maximum file size allowed is ' + (Number(20000) / (1024 * 1024)).toFixed(2) + 'mb'
          }
        }
      }
      return {
        status: e.status,
        error: {
          name: e.name,
          message: e.message
        }
      }
    }, () => { })
    login({ apiServer: app, UserModel: UserTestModel, AccountModel: AccountTestModel, SystemAdminModel: SystemAdminTestModel })
    app = app._expressServer
  })

  afterEach(async () => {
    await mongooseMemoryServer.purge()
  })

  afterAll(async () => {
    await mongooseMemoryServer.disconnect()
    await mongooseMemoryServer.stop()
  })

  test('login with email and password', async () => {
    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1 })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new SystemAdminTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2 })
    await user2.save()

    const res = await request(app)
      .post('/v1/system-admins/login/')
      .send({ email: user1.email, password: 'user1Password' })
    expect(res.body.status).toBe(200)
  })

  test('login with 2fa', async () => {
    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new SystemAdminTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2 })
    await user2.save()

    const res = await request(app)
      .post('/v1/system-admins/login/')
      .send({ email: user1.email, password: 'user1Password' })
    expect(res.body.status).toBe(200)
    expect(res.body.result.twoFactorLoginToken).toBeDefined()
  })

  test('success mfa-login', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return true
    })

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1._id } }, secrets[0])
    const res = await request(app)
      .post('/v1/system-admins/mfa-login')
      .set('authorization', 'Bearer ' + token)
      .send({ code: '123123' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.loginToken).toBeDefined()
    await mfaSpy.mockRestore()
  })

  test('success mfa-login', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return true
    })

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('twoFactorRecoverySecretTest') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1._id } }, secrets[0])
    const res = await request(app)
      .post('/v1/system-admins/mfa-login')
      .set('authorization', 'Bearer ' + token)
      .send({ recoveryCode: 'twoFactorRecoverySecretTest' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.loginToken).toBeDefined()
    await mfaSpy.mockRestore()
  })

  test('error invalid code mfa-login', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return false
    })

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1._id } }, secrets[0])
    const res = await request(app)
      .post('/v1/system-admins/mfa-login')
      .set('authorization', 'Bearer ' + token)
      .send({ code: '123123' })

    expect(res.body.status).toBe(401)
    expect(res.body.error.message).toBe('Invalid 2FA Code')
    await mfaSpy.mockRestore()
  })

  test('login with wrong email', async () => {
    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1 })
    await user1.save()

    const res = await request(app)
      .post('/v1/system-admins/login/')
      .send({ email: 'user3@gmail.com', password: 'user1Password' })

    expect(res.statusCode).toBe(401)
  })

  test('login with wrong password', async () => {
    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1 })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new SystemAdminTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2 })
    await user2.save()

    const res = await request(app)
      .post('/v1/system-admins/login/')
      .send({ email: user1.email, password: 'user3Password' })

    expect(res.statusCode).toBe(401)
  })
})

describe('System admin login test ', () => {
  let app
  let req, res, secrets
  const createNewUserHook = vi.fn()
  beforeAll(async () => {
    await mongooseMemoryServer.start()
    await mongooseMemoryServer.connect('test-db')
    process.env.NODE_ENV = 'development'
    process.env.SECRETS = 'verylongsecret1 verylongsecret2'
    secrets = process.env.SECRETS.split(' ')
    process.env.APP_URL = 'http://app.emailfox.link/'
    process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL = 'http://app.emailfox.link/v1/send-transactional'
    process.env.BLUEFOX_API_KEY = '<your_bluefox_api_key>'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FORGOT_PASSWORD = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_INVITATION = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_SELECT = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_VERIFY_EMAIL = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_VERIFY_EMAIL = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_FORGOT_PASSWORD = '123123'
    process.env.BLUEFOX_TEMPLATE_ID_ADMIN_INVITATION = '123123'
    process.env.TEST_STATIC_SERVER_URL = 'http://localhost:10007/'
    process.env.CDN_BASE_URL = 'http://localhost:10007/'
    process.env.AWS_BUCKET_PATH = './tmp/'
    process.env.AWS_BUCKET_NAME = 'bluefox'
    process.env.AWS_FOLDER_NAME = 'mua-accounts'
    process.env.AWS_REGION = '<your_aws_region>'
    process.env.AWS_ACCESS_KEY_ID = '<your_aws_access_key_id>'
    process.env.AWS_SECRET_ACCESS_KEY = '<your_aws_secret_access_key>'
    process.env.ALPHA_MODE = 'false'
    process.env.MAX_FILE_SIZE = '5242880'
    app = createApiServer((e) => {
      if (e.code === 'LIMIT_FILE_SIZE') {
        return {
          status: 413,
          error: {
            name: 'PAYLOAD_TOO_LARGE',
            message: 'File size limit exceeded. Maximum file size allowed is ' + (Number(20000) / (1024 * 1024)).toFixed(2) + 'mb'
          }
        }
      }
      return {
        status: e.status,
        error: {
          name: e.name,
          message: e.message
        }
      }
    }, () => { })
    login({ apiServer: app, UserModel: UserTestModel, AccountModel: AccountTestModel, SystemAdminModel: SystemAdminTestModel, hooks: { createNewUser: { post: createNewUserHook } } })
    app = app._expressServer
  })

  beforeEach(() => {
    // Mock the req object
    req = {
      params: {
        id: 'test-account-id',
        provider: 'google'
      }
      // Mock the body, headers, or query if needed
    }

    // Mock the res object
    res = {
      redirectUrl: '',
      statusCode: 200,
      setHeader: vi.fn((header, value) => {
        if (header === 'Location') {
          res.redirectUrl = value // Capture the redirect URL
        }
      }),
      end: vi.fn()
    }
  })

  afterEach(async () => {
    await mongooseMemoryServer.purge()
    vi.clearAllMocks()
  })

  afterAll(async () => {
    await mongooseMemoryServer.disconnect()
    await mongooseMemoryServer.stop()
  })

  test('login with provider', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options) => {
      return (req, res, next) => {
        res.redirect(`https://test/provider/${provider}/callback?state=${options.state}`)
        res.setHeader('Location', `https://test/provider/${provider}/callback?state=${options.state}`)
        res.end()
      }
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const response = await request(app)
      .post(`/v1/accounts/${account1._id}/login/provider/google`, req)
      .send()

    expect(mockAuthenticate).toHaveBeenCalledWith('google', expect.anything())

    expect(response.body.result.redirectUrl).toContain('https://test/provider/google/callback')
    mockAuthenticate.mockRestore()
  })

  test('login with provider', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options) => {
      return (req, res, next) => {
        res.redirect(`https://test/provider/google/callback?state=${options.state}`)
        res.setHeader('Location', `https://test/provider/google/callback?state=${options.state}`)
        res.end()
      }
    })

    const response = await request(app)
      .post('/v1/system-admins/login/provider', req)
      .send()

    expect(mockAuthenticate).toHaveBeenCalledWith('google', expect.anything())

    expect(response.body.result.redirectUrl).toContain('https://test/provider/google/callback')
    mockAuthenticate.mockRestore()
  })

  test('admin link with wrong provider', async () => {
    delete process.env.GOOGLE_CLIENT_ID
    delete process.env.GOOGLE_CLIENT_SECRET

    const response = await request(app)
      .post('/v1/system-admins/test123/link', req)
      .send()

    expect(response.body.error.message).toBe('Unsupported provider')
  })

  test('login with wrong provider', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const response = await request(app)
      .post(`/v1/accounts/${account1._id}/login/provider/test`, req)
      .send()

    expect(response.body.error.message).toBe('Unsupported provider')
  })

  test('link with provider', async () => {
    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options) => {
      return (req, res, next) => {
        res.redirect(`https://test/provider/${provider}/callback?state=${options.state}`)
        res.setHeader('Location', `https://test/provider/${provider}/callback?state=${options.state}`)
        res.end()
      }
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])
    const response = await request(app)
      .post(`/v1/accounts/${account1._id}/users/${user1._id}/link/provider/google`, req)
      .set('authorization', 'Bearer ' + token)
      .send()

    const state = jwt.verify(mockAuthenticate.mock.calls[0][1].state, secrets[0]).data
    expect(state).toEqual({ type: 'link', account: { _id: account1._id.toString() }, user: { _id: user1._id.toString() } })

    expect(mockAuthenticate).toHaveBeenCalledWith('google', expect.anything())

    expect(response.body.result.redirectUrl).toContain('https://test/provider/google/callback')
    mockAuthenticate.mockRestore()
  })

  test('admin link with provider', async () => {
    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options) => {
      return (req, res, next) => {
        res.redirect(`https://test/provider/${provider}/callback?state=${options.state}`)
        res.setHeader('Location', `https://test/provider/${provider}/callback?state=${options.state}`)
        res.end()
      }
    })

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1 })
    await user1.save()

    const token = jwt.sign({ type: 'admin', user: { _id: user1._id } }, secrets[0])
    const response = await request(app)
      .post(`/v1/system-admins/${user1._id}/link`, req)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(mockAuthenticate).toHaveBeenCalledWith('google', expect.anything())

    expect(response.body.result.redirectUrl).toContain('https://test/provider/google/callback')
    mockAuthenticate.mockRestore()
  })

  test('link with wrong provider', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const response = await request(app)
      .post(`/v1/accounts/${account1._id}/users/${user1._id}/link/provider/test`, req)
      .send()

    expect(response.body.error.message).toBe('Unsupported provider')
  })

  test('create with provider from scratch', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'
    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options) => {
      return (req, res, next) => {
        res.redirect(`https://test/provider/${provider}/callback?state=${options.state}`)
        res.setHeader('Location', `https://test/provider/${provider}/callback?state=${options.state}`)
        res.end()
      }
    })

    const response = await request(app)
      .post('/v1/accounts/create-account/provider/google', req)
      .send({})

    expect(mockAuthenticate).toHaveBeenCalledWith('google', expect.anything())

    expect(response.body.result.redirectUrl).toContain('https://test/provider/google/callback')
    mockAuthenticate.mockRestore()
  })

  test('create with provider from invitation', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'
    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options) => {
      return (req, res, next) => {
        res.redirect(`https://test/provider/${provider}/callback?state=${options.state}`)
        res.setHeader('Location', `https://test/provider/${provider}/callback?state=${options.state}`)
        res.end()
      }
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', accountId: account1._id })
    await user1.save()

    const response = await request(app)
      .post('/v1/accounts/create-account/provider/google', req)
      .send({ accountId: account1._id, userId: user1._id })

    expect(mockAuthenticate).toHaveBeenCalledWith('google', expect.anything())

    expect(response.body.result.redirectUrl).toContain('https://test/provider/google/callback')
    const state = jwt.verify(mockAuthenticate.mock.calls[0][1].state, secrets[0]).data
    expect(state.account).toEqual({ _id: account1._id.toString(), name: account1.name, urlFriendlyName: account1.urlFriendlyName })
    expect(state.user).toEqual({ _id: user1._id.toString(), verified: false })
    mockAuthenticate.mockRestore()
  })

  test('link with wrong provider', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    process.env.MICROSOFT_CLIENT_ID = 'microsoftClientId'
    process.env.MICROSOFT_CLIENT_SECRET = 'microsoftSecret'
    process.env.GITHUB_CLIENT_ID = 'githubClientId'
    process.env.GITHUB_CLIENT_SECRET = 'githubSecret'

    const response = await request(app)
      .post('/v1/accounts/create-account/provider/test', req)
      .send({})

    expect(response.body.error.message).toBe('Unsupported provider')
  })

  test('admin link with wrong provider', async () => {
    delete process.env.GOOGLE_CLIENT_ID
    delete process.env.GOOGLE_CLIENT_SECRET

    const response = await request(app)
      .post('/v1/system-admins/login/provider', req)
      .send({})

    expect(response.body.error.message).toBe('Unsupported provider')
  })

  test('admin login with google callback', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'id123123' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login' } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)
    console.log(response.header.location)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?adminLoginToken`)
    mockAuthenticate.mockRestore()
  })

  test('login with google callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'id123123', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    mockAuthenticate.mockRestore()
  })

  test('admin login with google callback error AUTHENTICATION_ERROR', async () => {
    const state = jwt.sign({ type: 'provider-state', data: { type: 'login' } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: 'test@gmail.com', name: 'name', profilePicture: 'http://test.com' }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('login with google callback error AUTHENTICATION_ERROR', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: 'test@gmail.com', name: 'name', profilePicture: 'http://test.com' }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('login with microsoft provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', microsoftProfileId: 'id123123', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/microsoft/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    mockAuthenticate.mockRestore()
  })

  test('login with github provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', githubProfileId: 'id123123', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    mockAuthenticate.mockRestore()
  })

  test('link with google provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?success=true`)
    mockAuthenticate.mockRestore()
  })

  test('admin link with google provider callback', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?success=true`)
    mockAuthenticate.mockRestore()
  })

  test('admin link with google provider callback error not found', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user122@gmail.com', name: 'user1' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: 'user1@gmail.com', name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=NOT_FOUND`)
    mockAuthenticate.mockRestore()
  })

  test('admin link with google provider callback error not found', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user122@gmail.com', name: 'user1' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: 'user1@gmail.com', name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=NOT_FOUND`)
    mockAuthenticate.mockRestore()
  })

  test('link with google provider callback error not found', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user122@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: 'user1@gmail.com', name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=NOT_FOUND`)
    mockAuthenticate.mockRestore()
  })

  test('link with microsoft provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/microsoft/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?success=true`)
    mockAuthenticate.mockRestore()
  })

  test('link with github provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'link', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?success=true`)
    mockAuthenticate.mockRestore()
  })

  test('create from scratch with provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'id123123', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create' } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?userData`)
    mockAuthenticate.mockRestore()
  })

  test('create from invitation with google provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    expect(createNewUserHook).toHaveBeenCalledWith({ accountId: account1._id.toString(), name: user1.name, email: user1.email })
    mockAuthenticate.mockRestore()
  })

  test('create from invitation with google provider callback skips hook for client', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, role: 'client' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    expect(createNewUserHook).not.toHaveBeenCalled()
    mockAuthenticate.mockRestore()
  })

  test('create from invitation with google provider callback skips hook for already verified user', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email, verified: true } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    expect(createNewUserHook).not.toHaveBeenCalled()
    mockAuthenticate.mockRestore()
  })

  test('create from invitation with google provider callback error not found', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user122@gmail.com', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.email } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: 'user1@gmail.com', name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=NOT_FOUND`)
    mockAuthenticate.mockRestore()
  })

  test('create from invitation with microsoft provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/microsoft/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    mockAuthenticate.mockRestore()
  })

  test('create from invitation with github provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        const user = { id: 'id123123', email: user1.email, name: user1.name, profilePicture: user1.profilePicture }
        callback(null, user)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?loginToken`)
    mockAuthenticate.mockRestore()
  })

  test('user failed error provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(null, false)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('err failed error provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(new Error('test'), false)
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('admin err failed error provider callback', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(new Error('test'), false)
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('passport error provider callback', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', account: { _id: account1._id, name: account1.name, urlFriendlyName: account1.urlFriendlyName }, user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        throw Error('test')
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('admin passport error provider callback', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1' })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'create', user: { _id: user1._id, email: user1.name } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        throw Error('test')
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)

    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('link with provider without token is rejected', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const response = await request(app)
      .post(`/v1/accounts/${account1._id}/users/${user1._id}/link/provider/google`, req)
      .send()

    expect(response.body.status).toBe(401)
  })

  test('link with provider for another user is forbidden', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { _id: user2._id }, account: { _id: account1._id } }, secrets[0])
    const response = await request(app)
      .post(`/v1/accounts/${account1._id}/users/${user1._id}/link/provider/google`, req)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(response.body.status).toBe(403)
  })

  test('admin link with provider for another admin is forbidden', async () => {
    process.env.GOOGLE_CLIENT_ID = 'googleClientId'
    process.env.GOOGLE_CLIENT_SECRET = 'googleSecret'
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1' })
    await user1.save()

    const token = jwt.sign({ type: 'admin', user: { _id: '123' } }, secrets[0])
    const response = await request(app)
      .post(`/v1/system-admins/${user1._id}/link`, req)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(response.body.status).toBe(403)
  })

  test('provider callback with forged unsigned state fails', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const state = Buffer.from(JSON.stringify({ type: 'link', account: { _id: account1._id }, user: { _id: user1._id } })).toString('base64')

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(null, { id: 'attackerGoogleId', email: user1.email })
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)
    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    const user = await UserTestModel.findById(user1._id)
    expect(user.googleProfileId).toBeUndefined()
    mockAuthenticate.mockRestore()
  })

  test('provider callback with a signed token that is not a provider state fails', async () => {
    const state = jwt.sign({ type: 'user', data: { type: 'login' } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(null, { id: 'id123123', email: 'user1@gmail.com' })
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    expect(response.status).toBe(302)
    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`)
    mockAuthenticate.mockRestore()
  })

  test('provider login with 2FA enabled asks for the 2FA code', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'id123123', accountId: account1._id, twoFactor: { enabled: true, secret: encrypt('secret') } })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login', account: { _id: account1._id } } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(null, { id: 'id123123', email: user1.email })
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/google/callback?state=' + state, req)
      .send()

    mockAuthenticate.mockRestore()
    expect(response.status).toBe(302)
    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?twoFactorLoginToken=`)
    const token = new URL(response.header.location).searchParams.get('twoFactorLoginToken')
    expect(jwt.verify(token, secrets[0]).type).toBe('2fa-login')
  })

  test('admin provider login with 2FA enabled asks for the 2FA code', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'id123123', twoFactor: { enabled: true, secret: encrypt('secret') } })
    await user1.save()

    const state = jwt.sign({ type: 'provider-state', data: { type: 'login' } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(null, { id: 'id123123', email: user1.email })
      }
    })

    const response = await request(app)
      .get('/v1/system-admins/provider/google/callback?state=' + state, req)
      .send()

    mockAuthenticate.mockRestore()
    expect(response.status).toBe(302)
    expect(response.header.location).toContain(`${process.env.APP_URL}provider-auth?adminTwoFactorLoginToken=`)
  })

  test('provider signup from scratch returns a signed provider-signup token', async () => {
    const state = jwt.sign({ type: 'provider-state', data: { type: 'create' } }, secrets[0])

    const mockAuthenticate = vi.spyOn(passport, 'authenticate').mockImplementation((provider, options, callback) => {
      return (req, res, next) => {
        callback(null, { id: 'gh1', email: 'new@gmail.com', name: 'new user' })
      }
    })

    const response = await request(app)
      .get('/v1/accounts/provider/github/callback?state=' + state, req)
      .send()

    mockAuthenticate.mockRestore()
    expect(response.status).toBe(302)
    const token = new URL(response.header.location).searchParams.get('userData')
    const data = jwt.verify(token, secrets[0])
    expect(data.type).toBe('provider-signup')
    expect(data.provider).toBe('github')
    expect(data.user).toMatchObject({ id: 'gh1', email: 'new@gmail.com' })
  })

  test('account mfa-login locks after too many invalid codes', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1.email }, account: { _id: account1._id } }, secrets[0])
    for (let i = 0; i < 5; i++) {
      const res = await request(app).post('/v1/accounts/mfa-login').set('authorization', 'Bearer ' + token).send({ code: '000000' })
      expect(res.body.status).toBe(401)
    }

    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => true)
    const locked = await request(app).post('/v1/accounts/mfa-login').set('authorization', 'Bearer ' + token).send({ code: '123123' })
    await mfaSpy.mockRestore()
    expect(locked.body.status).toBe(429)
  })

  test('admin mfa-login locks after too many invalid codes', async () => {
    const user1 = new SystemAdminTestModel({ email: 'user1@gmail.com', name: 'user1', twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: '2fa-login', user: { _id: user1._id, email: user1.email } }, secrets[0])
    for (let i = 0; i < 5; i++) {
      const res = await request(app).post('/v1/system-admins/mfa-login').set('authorization', 'Bearer ' + token).send({ code: '000000' })
      expect(res.body.status).toBe(401)
    }

    const locked = await request(app).post('/v1/system-admins/mfa-login').set('authorization', 'Bearer ' + token).send({ recoveryCode: 'recoveryCode' })
    expect(locked.body.status).toBe(429)
  })

  test('login with a non-string email is rejected', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name')
      .send({ email: { $ne: null }, password: 'anything' })
    expect(res.body.status).toBe(401)

    const resAdmin = await request(app)
      .post('/v1/system-admins/login')
      .send({ email: { $ne: null }, password: 'anything' })
    expect(resAdmin.body.status).toBe(401)
  })
  const mockCodeEmail = () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockImplementation(async (url) => {
      if (url === process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL) {
        return { ok: true, headers: { get: () => 'application/json' }, json: () => Promise.resolve({ result: { info: 'sent' }, status: 200 }) }
      }
      return { json: () => Promise.resolve({ success: true }) }
    })
    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'
    return fetchSpy
  }

  const sentCode = (fetchSpy) => {
    const call = fetchSpy.mock.calls.find(([url]) => url === process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL)
    return JSON.parse(call[1].body).data.code
  }

  test('login with code sends a code and the code returns a login token with the accounts', async () => {
    const fetchSpy = mockCodeEmail()
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()
    await new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true }).save()
    await new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account2._id, verified: true }).save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: 'user1@gmail.com', turnstileToken: 'valid-turnstile-token', withCode: true })

    expect(res.body.status).toBe(201)
    const emailCall = fetchSpy.mock.calls.find(([url]) => url === process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL)
    expect(JSON.parse(emailCall[1].body).transactionalId).toBe(process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_CODE)
    const code = sentCode(fetchSpy)
    expect(code).toMatch(/^[0-9]{6}$/)
    fetchSpy.mockRestore()

    const verify = await request(app)
      .post('/v1/accounts/login/code')
      .set('authorization', 'Bearer ' + res.body.result.codeToken)
      .send({ code })

    expect(verify.body.status).toBe(200)
    const loginToken = jwt.decode(verify.body.result.loginToken)
    expect(loginToken.type).toBe('login')
    expect(loginToken.user.email).toBe('user1@gmail.com')
    expect(loginToken.accounts.map(a => a.name).sort()).toEqual(['accountExample1', 'accountExample2'])

    const select = await request(app)
      .post('/v1/accounts/' + account2._id + '/login/select')
      .set('authorization', 'Bearer ' + verify.body.result.loginToken)
      .send()
    expect(select.body.status).toBe(200)
    expect(select.body.result.loginToken).toBeDefined()
  })

  test('login with code and unknown email returns a code token but sends nothing', async () => {
    const fetchSpy = mockCodeEmail()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: 'notfound@gmail.com', turnstileToken: 'valid-turnstile-token', withCode: true })

    expect(res.body.status).toBe(201)
    expect(res.body.result.codeToken).toBeDefined()
    expect(fetchSpy.mock.calls.find(([url]) => url === process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL)).toBeUndefined()
    fetchSpy.mockRestore()

    const verify = await request(app)
      .post('/v1/accounts/login/code')
      .set('authorization', 'Bearer ' + res.body.result.codeToken)
      .send({ code: '123456' })
    expect(verify.body.status).toBe(401)
  })

  test('send magic link with urlFriendlyName and code returns a login token for that account', async () => {
    const fetchSpy = mockCodeEmail()
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    await new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, verified: true }).save()

    const res = await request(app)
      .post('/v1/accounts/' + account1.urlFriendlyName + '/login/url-friendly-name/magic-link')
      .send({ email: 'user1@gmail.com', turnstileToken: 'valid-turnstile-token', withCode: true })

    expect(res.body.status).toBe(201)
    const code = sentCode(fetchSpy)
    fetchSpy.mockRestore()

    const verify = await request(app)
      .post('/v1/accounts/login/code')
      .set('authorization', 'Bearer ' + res.body.result.codeToken)
      .send({ code })
    expect(verify.body.status).toBe(200)
    expect(jwt.decode(verify.body.result.loginToken).accounts.map(a => a.urlFriendlyName)).toEqual(['urlFriendlyNameExample1'])
  })

  test('send magic link with urlFriendlyName, code and unknown email returns a code token', async () => {
    const fetchSpy = mockCodeEmail()

    const res = await request(app)
      .post('/v1/accounts/doesNotExist/login/url-friendly-name/magic-link')
      .send({ email: 'notfound@gmail.com', turnstileToken: 'valid-turnstile-token', withCode: true })

    fetchSpy.mockRestore()
    expect(res.body.status).toBe(201)
    expect(jwt.decode(res.body.result.codeToken).accounts).toEqual([])
  })

  test('login code locks after too many invalid codes', async () => {
    const fetchSpy = mockCodeEmail()
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    await new UserTestModel({ email: 'locked@gmail.com', name: 'user1', accountId: account1._id, verified: true }).save()

    const res = await request(app)
      .post('/v1/accounts/login')
      .send({ email: 'locked@gmail.com', turnstileToken: 'valid-turnstile-token', withCode: true })
    const code = sentCode(fetchSpy)
    fetchSpy.mockRestore()
    const wrong = code === '000000' ? '111111' : '000000'

    for (let i = 0; i < 5; i++) {
      const attempt = await request(app).post('/v1/accounts/login/code').set('authorization', 'Bearer ' + res.body.result.codeToken).send({ code: wrong })
      expect(attempt.body.status).toBe(401)
    }

    const locked = await request(app).post('/v1/accounts/login/code').set('authorization', 'Bearer ' + res.body.result.codeToken).send({ code })
    expect(locked.body.status).toBe(429)
  })
})
