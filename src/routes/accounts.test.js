import { describe, test, expect, beforeAll, afterEach, afterAll, vi } from 'vitest'
import createApiServer from 'express-async-api'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import mongoose from 'mongoose'
import request from 'supertest'
import captcha from '../helpers/captcha.js'

import createMongooseMemoryServer from 'mongoose-memory'

import accounts from './accounts.js'
import aws from '../helpers/awsBucket.js'
import StaticServer from 'static-server'

import path from 'path'
import { fileURLToPath } from 'url'

const mongooseMemoryServer = createMongooseMemoryServer(mongoose)

const __dirname = path.dirname(fileURLToPath(import.meta.url))

const AccountTestModel = mongoose.model('AccountTest', new mongoose.Schema({
  name: { type: String },
  urlFriendlyName: { type: String, unique: true },
  logo: { type: String },
  registrationInfo: { ip: String, userAgent: String, referer: String, email: String }
}, { timestamps: true }))

const UserTestModel = mongoose.model('UserTest', new mongoose.Schema({
  name: { type: String },
  email: { type: String, lowercase: true, required: true, match: /.+[\\@].+\..+/ },
  password: { type: String },
  role: { type: String, default: 'user', enum: ['user', 'admin'] },
  accountId: { type: mongoose.Schema.Types.ObjectId, ref: 'Account', required: true },
  profilePicture: { type: String },
  googleProfileId: { type: String },
  microsoftProfileId: { type: String },
  githubProfileId: { type: String },
  verified: { type: Boolean, default: false }
}, { timestamps: true }))

describe('accounts test', () => {
  let app
  let s3
  let originalEnv
  let server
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

    process.env.TEST_STATIC_SERVER_URL = 'http://localhost:10007/'
    process.env.CDN_BASE_URL = 'http://localhost:10007/'
    process.env.AWS_BUCKET_PATH = './tmp/'
    process.env.AWS_BUCKET_NAME = 'bluefox'
    process.env.AWS_FOLDER_NAME = 'mua-accounts'
    process.env.AWS_REGION = '<your_aws_region>'
    process.env.AWS_ACCESS_KEY_ID = '<your_aws_access_key_id>'
    process.env.AWS_SECRET_ACCESS_KEY = '<your_aws_secret_access_key>'
    process.env.MAX_FILE_SIZE = '5242880'
    originalEnv = process.env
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
    await accounts({ apiServer: app, UserModel: UserTestModel, AccountModel: AccountTestModel })
    app = app._expressServer

    s3 = await aws()
    server = new StaticServer({
      rootPath: './tmp/' + process.env.AWS_BUCKET_NAME, // required, the root of the server file tree
      port: parseInt(process.env.TEST_STATIC_SERVER_URL.split(':')[2]), // required, the port to listen
      name: process.env.TEST_STATIC_SERVER_URL
    })
  })

  afterEach(async () => {
    await mongooseMemoryServer.purge()
    process.env = originalEnv
    await server.stop()
  })

  afterAll(async () => {
    await s3.deleteBucket({ Bucket: process.env.AWS_BUCKET_NAME }).promise()

    await mongooseMemoryServer.disconnect()
    await mongooseMemoryServer.stop()
  })

  test('success get all accounts   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success get account by urlFriendlyName  /v1/accounts/by-url-friendly-name/:urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const res = await request(app)
      .get('/v1/accounts/by-url-friendly-name/' + account1.urlFriendlyName)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.name).toBe('accountExample1')
  })

  test('error get account by urlFriendlyName account not found  /v1/accounts/by-url-friendly-name/:urlFriendlyName', async () => {
    const res = await request(app)
      .get('/v1/accounts/by-url-friendly-name/urlFriendlyNameTest')
      .send()

    expect(res.body.status).toBe(404)
  })

  test('get all accounts unAuthorized header   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('success admin create account   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })

    expect(res.body.status).toBe(201)
  })

  test('admin create account unAuthorized header    /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })

    expect(res.body.status).toBe(403)
  })

  test('success get accounts filtered by user email   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'findme@example.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'other@example.com', name: 'user2', password: hash2, accountId: account2._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .query({ 'filter[userEmail]': 'findme' })
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.items.length).toBe(1)
    expect(res.body.result.items[0].name).toBe('accountExample1')
  })

  test('success get accounts filtered by user email case insensitive   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'FindMe@example.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .query({ 'filter[userEmail]': 'FINDME' })
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.items.length).toBe(1)
    expect(res.body.result.items[0].name).toBe('accountExample1')
  })

  test('success get accounts filtered by user email with no matches   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@example.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .query({ 'filter[userEmail]': 'notexist@example.com' })
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.items.length).toBe(0)
  })

  test('get all accounts returns users count, admins and same ip count   /v1/accounts/', async () => {
    const account1 = await AccountTestModel.create({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1', registrationInfo: { ip: '198.51.100.7' } })
    const account2 = await AccountTestModel.create({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2', registrationInfo: { ip: '198.51.100.7' } })
    const account3 = await AccountTestModel.create({ name: 'accountExample3', urlFriendlyName: 'urlFriendlyNameExample3' })

    await UserTestModel.create({ email: 'admin1@gmail.com', name: 'admin1', role: 'admin', accountId: account1._id })
    await UserTestModel.create({ email: 'user1@gmail.com', name: 'user1', role: 'user', accountId: account1._id })
    await UserTestModel.create({ email: 'admin2@gmail.com', name: 'admin2', role: 'admin', accountId: account1._id })
    await UserTestModel.create({ email: 'user2@gmail.com', name: 'user2', role: 'user', accountId: account2._id })

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    const byId = Object.fromEntries(res.body.result.items.map(a => [a._id, a]))
    expect(byId[account1._id]).toMatchObject({ usersCount: 3, admins: ['admin1@gmail.com', 'admin2@gmail.com'], sameIpCount: 2 })
    expect(byId[account2._id]).toMatchObject({ usersCount: 1, admins: [], sameIpCount: 2 })
    expect(byId[account3._id]).toMatchObject({ usersCount: 0, admins: [], sameIpCount: 0 })
  })

  test('get accounts filtered by signup ip   /v1/accounts/', async () => {
    await AccountTestModel.create({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1', registrationInfo: { ip: '198.51.100.7' } })
    await AccountTestModel.create({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2', registrationInfo: { ip: '203.0.113.24' } })

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/')
      .query({ 'filter[registrationInfo.ip]': '198.51.100.7' })
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.items.length).toBe(1)
    expect(res.body.result.items[0].name).toBe('accountExample1')
  })

  test('success get accounts filtered by user email containing + sign   /v1/accounts/', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user+tag@example.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    // + is decoded as space by URL parsers, so we simulate that here
    const res = await request(app)
      .get('/v1/accounts/')
      .query({ 'filter[userEmail]': 'user tag@example.com' })
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.items.length).toBe(1)
    expect(res.body.result.items[0].name).toBe('accountExample1')
  })

  test('success get account by id   /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success get account by id   /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('get account by id unAuthorized header   /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('success update account name by admin   /v1/accounts/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'accountNameUpdated' })

    expect(res.body.status).toBe(200)
  })

  test('update account name by user role admin   /v1/accounts/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'accountNameUpdated' })

    expect(res.body.status).toBe(200)
  })

  test('update account name error unAuthorized header   /v1/accounts/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'accountNameUpdated' })

    expect(res.body.status).toBe(403)
  })

  test('update account unAuthorized user   /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const id = new mongoose.Types.ObjectId()
    const token = jwt.sign({ type: 'user', account: { _id: id }, role: 'user' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'accountNameUpdated' })

    expect(res.body.status).toBe(403)
  })

  test('success update account urlFriendlyName by admin   /v1/accounts/:id/urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/urlFriendlyName')
      .set('authorization', 'Bearer ' + token)
      .send({ urlFriendlyName: 'accountUrlFriendlyNameUpdated' })

    expect(res.body.status).toBe(200)
  })

  test('update account urlFriendlyName by user role admin   /v1/accounts/:id/urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/urlFriendlyName')
      .set('authorization', 'Bearer ' + token)
      .send({ urlFriendlyName: 'accountUrlFriendlyNameUpdated' })

    expect(res.body.status).toBe(200)
  })

  test('update account urlFriendlyName error unAuthorized header   /v1/accounts/:id/urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/urlFriendlyName')
      .set('authorization', 'Bearer ' + token)
      .send({ urlFriendlyName: 'accountUrlFriendlyNameUpdated' })

    expect(res.body.status).toBe(403)
  })

  test('update account unAuthorized user   /v1/accounts/:id/urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const id = new mongoose.Types.ObjectId()
    const token = jwt.sign({ type: 'user', account: { _id: id }, role: 'user' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/urlFriendlyName')
      .set('authorization', 'Bearer ' + token)
      .send({ urlFriendlyName: 'accountUrlFriendlyNameUpdated' })

    expect(res.body.status).toBe(403)
  })

  test('success delete account  /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const account3 = new AccountTestModel({ name: 'accountExample3', urlFriendlyName: 'urlFriendlyNameExample3' })
    await account3.save()

    const account4 = new AccountTestModel({ name: 'accountExample4', urlFriendlyName: 'urlFriendlyNameExample4' })
    await account4.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user1Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const hash3 = await bcrypt.hash('user1Password', 10)
    const user3 = new UserTestModel({ email: 'user3@gmail.com', name: 'user3', password: hash3, accountId: account1._id })
    await user3.save()

    const hash4 = await bcrypt.hash('user1Password', 10)
    const user4 = new UserTestModel({ email: 'user4@gmail.com', name: 'user4', password: hash4, accountId: account1._id })
    await user4.save()

    const token = jwt.sign({ type: 'delete', systemAdmin: true }, secrets[0])
    const res = await request(app)
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  async function createHookedApp (hooks) {
    const hookedApp = createApiServer((e) => ({ status: e.status, error: { name: e.name, message: e.message } }), () => { })
    await accounts({ apiServer: hookedApp, UserModel: UserTestModel, AccountModel: AccountTestModel, hooks })
    return hookedApp._expressServer
  }

  test('delete account runs the pre hook with the account before deleting  /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const pre = vi.fn()
    const post = vi.fn()
    const token = jwt.sign({ type: 'delete', systemAdmin: true }, secrets[0])
    const res = await request(await createHookedApp({ deleteAccount: { pre, post } }))
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(pre).toHaveBeenCalledTimes(1)
    expect(pre.mock.calls[0][2].name).toBe('accountExample1')
    expect(post).toHaveBeenCalledTimes(1)
    expect(await AccountTestModel.findById(account1._id)).toBeNull()
  })

  test('delete account aborts when the pre hook throws  /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const post = vi.fn()
    const pre = () => {
      const error = new Error('Could not cancel subscription')
      error.status = 400
      error.name = 'VALIDATION_ERROR'
      throw error
    }
    const token = jwt.sign({ type: 'delete', systemAdmin: true }, secrets[0])
    const res = await request(await createHookedApp({ deleteAccount: { pre, post } }))
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Could not cancel subscription')
    expect(post).not.toHaveBeenCalled()
    expect(await AccountTestModel.findById(account1._id)).not.toBeNull()
    expect(await UserTestModel.findById(user1._id)).not.toBeNull()
  })

  test('delete account error unAuthorized header   /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('success create account   /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(200)
    await fetchSpy.mockRestore()
  })

  test('create account saves registration info from request headers   /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .set('x-real-ip', '203.0.113.24')
      .set('user-agent', 'test browser')
      .set('referer', 'https://app.example.com/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(200)
    const account = await AccountTestModel.findOne({ urlFriendlyName: 'account1UrlFriendlyName' })
    expect(account.registrationInfo.toObject()).toEqual({ ip: '203.0.113.24', userAgent: 'test browser', referer: 'https://app.example.com/accounts/create', email: 'user1@gmail.com' })
    await fetchSpy.mockRestore()
  })

  test('create account without x-real-ip header saves the connection ip   /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(200)
    const account = await AccountTestModel.findOne({ urlFriendlyName: 'account1UrlFriendlyName' })
    expect(account.registrationInfo.ip).toMatch(/127\.0\.0\.1|::1/)
    await fetchSpy.mockRestore()
  })

  test('error create account password not matched  /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword123' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(400)
    await fetchSpy.mockRestore()
  })

  test('error create account without password, google, microsoft or github  /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Please provide password or create using Google, Microsoft or Github')

    await fetchSpy.mockRestore()
  })

  test('success create account with google, microsoft or github  /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const captchaData = await captcha.generate(secrets)
    const providerToken = jwt.sign({ type: 'provider-signup', provider: 'github', user: { id: 'gh123', email: 'user1@gmail.com', name: 'user1', profilePicture: 'pic.png' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'other@gmail.com', googleProfileId: 'forged', providerToken },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    await fetchSpy.mockRestore()
    expect(res.body.status).toBe(200)
    const created = await UserTestModel.findOne({ githubProfileId: 'gh123' })
    expect(created.email).toBe('user1@gmail.com')
    expect(created.googleProfileId).toBeUndefined()
    expect(created.verified).toBe(true)
  })

  test('create account with raw provider id and no signed token is rejected  /v1/accounts/create', async () => {
    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'victim@gmail.com', googleProfileId: 'forged' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Please provide password or create using Google, Microsoft or Github')
    const users = await UserTestModel.find({ email: 'victim@gmail.com' })
    expect(users.length).toBe(0)
  })

  test('create account with a signed token of another type is rejected  /v1/accounts/create', async () => {
    const captchaData = await captcha.generate(secrets)
    const providerToken = jwt.sign({ type: 'login', provider: 'google', user: { id: 'g1', email: 'victim@gmail.com' } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'victim@gmail.com', providerToken },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(400)
  })

  test('error fetch', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ error: { name: 'error', message: 'error test' }, status: 400 })
    })
    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(400)
    await fetchSpy.mockRestore()
  })

  test('error captcha', async () => {
    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })
    expect(res.body.status).toBe(400)
  })

  test('success create account with turnstile token  /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValueOnce({
      json: () => Promise.resolve({ success: true })
    }).mockResolvedValueOnce({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        turnstileToken: 'valid-turnstile-token',
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(200)
    await fetchSpy.mockRestore()
  })

  test('error create account with invalid turnstile token  /v1/accounts/create', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      json: () => Promise.resolve({ success: false })
    })

    process.env.TURNSTILE_SECRET_KEY = 'test-secret-key'

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        turnstileToken: 'invalid-turnstile-token',
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'account1UrlFriendlyName' }
      })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Security check failed. Please try again.')
    await fetchSpy.mockRestore()
  })

  test('create account urlFriendlyName exist   /v1/accounts/create', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@gmail.com', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'urlFriendlyNameExample1' }
      })

    expect(res.body.status).toBe(409)
  })

  test('create account user invaid email error   /v1/accounts/create', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const captchaData = await captcha.generate(secrets)

    const res = await request(app)
      .post('/v1/accounts/create')
      .send({
        captchaText: captchaData.text,
        captchaProbe: captchaData.probe,
        user: { name: 'user1', email: 'user1@z', password: 'userPassword', newPasswordAgain: 'userPassword' },
        account: { name: 'account1', urlFriendlyName: 'urlFriendlyNameExample12' }
      })

    expect(res.body.status).toBe(400)
    expect(await AccountTestModel.count()).toBe(1)
  })

  test('success check-availability   /v1/accounts/check-availability', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const res = await request(app)
      .get('/v1/accounts/check-availability')
      .query({
        urlFriendlyName: 'urlFriendlyNameExample1'
      }).send()

    expect(res.body.status).toBe(200)
  })

  test('check-availability account not found   /v1/accounts/check-availability', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const res = await request(app)
      .get('/v1/accounts/check-availability')
      .query({
        urlFrientlyName: 'test'
      })
      .send()
    expect(res.body.status).toBe(200)
  })

  test('success upload logo ', async () => {
    process.env.CDN_BASE_URL = process.env.TEST_STATIC_SERVER_URL

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app).post(`/v1/accounts/${account1._id}/logo`)
      .set('authorization', 'Bearer ' + token)
      .attach('logo', path.join(__dirname, '..', 'helpers/testPics', 'test.png'))

    const accountData = await request(app)
      .get('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    await server.start()
    const pic = await fetch(accountData.body.result.logo)
    expect(pic.status).toBe(200)
    expect(res.body.status).toBe(200)
  })

  test('upload logo max file size error ', async () => {
    process.env.CDN_BASE_URL = process.env.TEST_STATIC_SERVER_URL
    process.env.MAX_FILE_SIZE = 20000
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    let sizeTestApp = createApiServer((e) => {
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
    await accounts({ apiServer: sizeTestApp, UserModel: UserTestModel, AccountModel: AccountTestModel })
    sizeTestApp = sizeTestApp._expressServer

    const res = await request(sizeTestApp).post(`/v1/accounts/${account1._id}/logo`)
      .set('authorization', 'Bearer ' + token)
      .attach('logo', path.join(__dirname, '..', 'helpers/testPics', 'test.png'))

    expect(res.body.status).toBe(413)
    expect(res.body.error.message).toBe('File size limit exceeded. Maximum file size allowed is 0.02mb')
  })

  test('success delete logo ', async () => {
    process.env.CDN_BASE_URL = process.env.TEST_STATIC_SERVER_URL

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const uploadRes = await request(app).post(`/v1/accounts/${account1._id}/logo`)
      .set('authorization', 'Bearer ' + token)
      .attach('logo', path.join(__dirname, '..', 'helpers/testPics', 'test.png'))

    await server.start()
    const picBeforeDelete = await fetch(uploadRes.body.result.logo)
    expect(picBeforeDelete.status).toBe(200)

    const res = await request(app).delete(`/v1/accounts/${account1._id}/logo`)
      .set('authorization', 'Bearer ' + token).send()

    const pic = await fetch(uploadRes.body.result.logo)
    expect(pic.status).toBe(404)
    expect(res.body.status).toBe(200)
  })

  test('success delete own account by account admin  /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'delete', role: 'admin', user: { _id: '123' }, account: { _id: account1._id } }, secrets[0])
    const res = await request(app)
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('delete another account by account admin is forbidden  /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const token = jwt.sign({ type: 'delete', role: 'admin', user: { _id: '123' }, account: { _id: account2._id } }, secrets[0])
    const res = await request(app)
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
    const stillThere = await AccountTestModel.findById(account1._id)
    expect(stillThere).not.toBeNull()
  })

  test('delete account by account user with role user is forbidden  /v1/accounts/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'delete', role: 'user', user: { _id: '123' }, account: { _id: account1._id } }, secrets[0])
    const res = await request(app)
      .delete('/v1/accounts/' + account1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('update another account name, urlFriendlyName and logo by account admin is forbidden', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account2._id } }, secrets[0])
    const resName = await request(app)
      .patch('/v1/accounts/' + account1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'hacked' })
    expect(resName.body.status).toBe(403)

    const resUrl = await request(app)
      .patch('/v1/accounts/' + account1._id + '/urlFriendlyName')
      .set('authorization', 'Bearer ' + token)
      .send({ urlFriendlyName: 'hacked' })
    expect(resUrl.body.status).toBe(403)

    const resLogo = await request(app)
      .delete('/v1/accounts/' + account1._id + '/logo')
      .set('authorization', 'Bearer ' + token)
      .send()
    expect(resLogo.body.status).toBe(403)
  })

  test('public account lookup returns only login page fields  /v1/accounts/by-url-friendly-name/:urlFriendlyName', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1', logo: 'logo.png' })
    await account1.save()

    const res = await request(app)
      .get('/v1/accounts/by-url-friendly-name/urlFriendlyNameExample1?select[createdAt]=1')
      .send()

    expect(res.body.status).toBe(200)
    expect(Object.keys(res.body.result).sort()).toEqual(['_id', 'logo', 'name', 'urlFriendlyName'])
  })
})
