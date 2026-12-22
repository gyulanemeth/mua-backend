import { describe, test, expect, beforeAll, afterEach, afterAll, vi } from 'vitest'
import createApiServer from 'express-async-api'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import mongoose from 'mongoose'
import request from 'supertest'
import StaticServer from 'static-server'

import createMongooseMemoryServer from 'mongoose-memory'

import aws from '../helpers/awsBucket.js'

import path from 'path'
import { fileURLToPath } from 'url'
import { encrypt } from '../helpers/decryptEncryptHandler.js'

import users from './users.js'
import mfa from '../helpers/mfa.js'

const mongooseMemoryServer = createMongooseMemoryServer(mongoose)

const __dirname = path.dirname(fileURLToPath(import.meta.url))

const ProjectTestModel = mongoose.model('ProjectTest', new mongoose.Schema({
  accountId: { type: mongoose.Schema.Types.ObjectId, ref: 'Account', required: true },
  name: { type: String }
}, { timestamps: true }))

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

describe('users test', () => {
  let app
  let s3
  let server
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
    users({ apiServer: app, UserModel: UserTestModel, AccountModel: AccountTestModel, ProjectModel: ProjectTestModel })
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
    await server.stop()
  })

  afterAll(async () => {
    await s3.deleteBucket({ Bucket: process.env.AWS_BUCKET_NAME }).promise()

    await mongooseMemoryServer.disconnect()
    await mongooseMemoryServer.stop()
  })

  test('success update user name in account by admin  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'userUpdate' })

    expect(res.body.status).toBe(200)
  })

  test('success resend finalize user  /v1/accounts/:accoutId/users/:userId/resend-finalize-registration', async () => {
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

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/resend-finalize-registration')
      .send()

    expect(res.body.status).toBe(200)

    await fetchSpy.mockRestore()
  })

  test('success resend finalize user client  /v1/accounts/:accoutId/users/:userId/resend-finalize-registration', async () => {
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

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/resend-finalize-registration')
      .send()

    expect(res.body.status).toBe(200)
    await fetchSpy.mockRestore()
  })

  test('error fetch', async () => {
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

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/resend-finalize-registration')
      .send()

    expect(res.body.status).toBe(400)
    await fetchSpy.mockRestore()
  })

  test('success update user name in account by user with role admin  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'userUpdate' })

    expect(res.body.status).toBe(200)
  })

  test('success update user name in account by user himself  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'userUpdate' })

    expect(res.body.status).toBe(200)
  })

  test('update user name unAuthorized header  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'userUpdate' })

    expect(res.body.status).toBe(403)
  })

  test('update undefined user name  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'userUpdate' })

    expect(res.body.status).toBe(403)
  })

  test('success update user password in account by admin  /v1/accounts/:accountId/users/:id/password', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ oldPassword: 'user1Password', newPassword: 'updatePassword', newPasswordAgain: 'updatePassword' })

    expect(res.body.status).toBe(200)
  })

  test('success send create password email user client /v1/accounts/:accountId/users/:id/password', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({
      email: 'user1@gmail.com',
      name: 'user1',
      googleProfileId: 'googleProfileId',
      accountId: account1._id,
      role: 'client',
      projectsAccess: [{
        projectId: mongoose.Types.ObjectId(),
        permission: 'editor'
      }]
    })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, user: { _id: user1._id } }, secrets[0])
    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ newPassword: 'newPassword', newPasswordAgain: 'newPassword' })

    expect(res.body.result.success).toBe(true)
    await fetchSpy.mockRestore()
  })

  test('success send create password email user /v1/accounts/:accountId/users/:id/password', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'googleProfileId', accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, user: { _id: user1._id } }, secrets[0])
    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ newPassword: 'newPassword', newPasswordAgain: 'newPassword' })

    expect(res.body.result.success).toBe(true)
    await fetchSpy.mockRestore()
  })

  test('success update user password in account by user with role admin  /v1/accounts/:accountId/users/:id/password', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ oldPassword: 'user1Password', newPassword: 'updatePassword', newPasswordAgain: 'updatePassword' })

    expect(res.body.status).toBe(200)
  })

  test('success update user password in account by user himself  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ oldPassword: 'user1Password', newPassword: 'updatePassword', newPasswordAgain: 'updatePassword' })

    expect(res.body.status).toBe(200)
  })

  test('update user password unAuthorized header  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ newPassword: 'updatePassword', newPasswordAgain: 'updatePassword' })

    expect(res.body.status).toBe(403)
  })

  test('update password undefined user  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ newPassword: 'updatePassword', newPasswordAgain: 'updatePassword' })

    expect(res.body.status).toBe(403)
  })

  test('update user password in account by admin Validation error  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ newPassword: 'updatePassword', newPasswordAgain: 'update111111Password' })

    expect(res.body.status).toBe(400)
  })

  test('update user password not match with old password error   /v1/accounts/:accountId/users/:id/password', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/password')
      .set('authorization', 'Bearer ' + token)
      .send({ oldPassword: 'userPassword', newPassword: 'updatePassword', newPasswordAgain: 'updatePassword' })

    expect(res.body.status).toBe(400)
  })

  test('success update user role in account by admin  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin' })

    expect(res.body.status).toBe(200)
  })

  test('error update user role in account by admin missing projectsAccess /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'client', projectsAccess: [] })

    expect(res.body.status).toBe(400)
  })

  test('success update user role in account by user with role admin  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin' })

    expect(res.body.status).toBe(200)
  })

  test('update user role in account methode not allowed error (last admin)  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, role: 'admin', accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'user' })
    expect(res.body.status).toBe(405)
  })

  test('success update user role from admin to user in account by admin   /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', role: 'admin', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'user' })

    expect(res.body.status).toBe(200)
  })

  test('update user role unAuthorized header  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin' })

    expect(res.body.status).toBe(403)
  })

  test('update undefined user role  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin' })

    expect(res.body.status).toBe(403)
  })

  test('update user role in account error last admin  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'user' })

    expect(res.body.status).toBe(405)
  })

  test('success delete user in account by admin  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'delete', systemAdmin: true }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success delete user  in account by user with role admin  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'delete', user: { _id: 123123 }, account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success delete user where admin more than 1   /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', role: 'admin', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'delete', systemAdmin: true }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('delete user role unAuthorized header  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin' })

    expect(res.body.status).toBe(403)
  })

  test('update undefined user role  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('delete user role in account error last admin  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'delete', account: { _id: account1._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(405)
  })

  test('success get user access token with admin   /v1/accounts/:accountId/users/:id/access-token ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id + '/access-token')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success get user access token client  /v1/accounts/:accountId/users/:id/access-token ', async () => {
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

    const token = jwt.sign({ type: 'login', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id + '/access-token')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success get user access token with user same user   /v1/accounts/:accountId/users/:id/access-token ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id + '/access-token')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('get user access token unAuthorized header   /v1/accounts/:accountId/users/:id/access-token ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value', user: { _id: user1._id, accountId: account1._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id + '/access-token')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('success post user finalize-registration   /v1/accounts/:accountId/users/:id/finalize-registration ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'user', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'registration', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/finalize-registration')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('post user finalize-registration unAuthorized header   /v1/accounts/:accountId/users/:id/finalize-registration ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'user', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user1Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', role: 'user', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/finalize-registration')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('get projects-for-access   /v1/accounts/:accountId/projects-for-access', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'user', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user1Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', role: 'user', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/projects-for-access')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('get projects-for-access disabled  /v1/accounts/:accountId/projects-for-access', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'user', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user1Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', role: 'user', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    let app2 = createApiServer((e) => {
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
    await users({ apiServer: app2, UserModel: UserTestModel, AccountModel: AccountTestModel })
    app2 = app2._expressServer

    const res = await request(app2)
      .get('/v1/accounts/' + account1._id + '/projects-for-access')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.disabled).toBe(true)
  })

  test('post user finalize-registration for undefined account   /v1/accounts/:accountId/users/:id/finalize-registration ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()
    const id = new mongoose.Types.ObjectId()
    const token = jwt.sign({ type: 'registration', user: { _id: user1._id }, account: { _id: id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + id + '/users/' + user1._id + '/finalize-registration')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(404)
  })

  test('post user finalize-registration for undefined user   /v1/accounts/:accountId/users/:id/finalize-registration ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', role: 'admin', password: hash1, accountId: account1._id })
    await user1.save()

    const id = new mongoose.Types.ObjectId()
    const token = jwt.sign({ type: 'registration', user: { _id: id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + id + '/finalize-registration')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(404)
  })

  test('success get all account users  by admin  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.items[0].twoFactor).toBeUndefined()
  })

  test('get users list returns sign-in methods as booleans only /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    await UserTestModel.create({ email: 'user1@gmail.com', name: 'user1', password: hash1, googleProfileId: 'google123', accountId: account1._id })
    await UserTestModel.create({ email: 'user2@gmail.com', name: 'user2', githubProfileId: 'gh123', microsoftProfileId: 'ms123', accountId: account1._id })

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    const byEmail = Object.fromEntries(res.body.result.items.map(u => [u.email, u]))
    expect(byEmail['user1@gmail.com']).toMatchObject({ password: true, googleProfileId: true, microsoftProfileId: false, githubProfileId: false })
    expect(byEmail['user2@gmail.com']).toMatchObject({ password: false, googleProfileId: false, microsoftProfileId: true, githubProfileId: true })
  })

  test('update user role ignores fields other than role and projectsAccess /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, role: 'user' })
    await user1.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin', email: 'attacker@gmail.com', googleProfileId: 'attacker-google-id', twoFactor: { enabled: false } })

    expect(res.body.status).toBe(200)
    const stored = await UserTestModel.findById(user1._id).lean()
    expect(stored.role).toBe('admin')
    expect(stored.email).toBe('user1@gmail.com')
    expect(stored.googleProfileId).toBeUndefined()
  })

  test('success get all account users by user  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', role: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('get all account users unAuthorized header  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('get all account users account not found  /v1/accounts/:accountId/users', async () => {
    const id = new mongoose.Types.ObjectId()
    const token = jwt.sign({ type: 'user', role: 'user', account: { _id: id } }, secrets[0])
    const res = await request(app)
      .get('/v1/accounts/' + id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(404)
  })

  test('success add user  by admin  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ email: 'user2@gmail.com', name: 'user2', password: 'user2Password' })

    expect(res.body.status).toBe(201)
  })

  test('success add user by account admin  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ email: 'user2@gmail.com', name: 'user2', password: 'user2Password' })

    expect(res.body.status).toBe(201)
  })

  test('add user unAuthorized header  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ email: 'user2@gmail.com', name: 'user2', password: 'user2Password' })

    expect(res.body.status).toBe(403)
  })

  test('add user user exist error  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ email: 'user1@gmail.com', name: 'user1', password: 'user1Password' })

    expect(res.body.status).toBe(405)
  })

  test('add user undefined account  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])
    const id = new mongoose.Types.ObjectId()
    const res = await request(app)
      .post('/v1/accounts/' + id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ email: 'user2@gmail.com', name: 'user2', password: 'user2Password' })

    expect(res.body.status).toBe(404)
  })

  test('success get account user  by admin  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success get account user by user  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('get account user unAuthorized header  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'value' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('get account user account not found  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])
    const id = new mongoose.Types.ObjectId()
    const res = await request(app)
      .get('/v1/accounts/' + id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('get account user user not found  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'user' }, secrets[0])
    const id = new mongoose.Types.ObjectId()
    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('success patch email req send  /v1/accounts/:accountId/users/:id/email', async () => {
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
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email`).set('authorization', 'Bearer ' + token).send({ newEmail: 'userUpdate@gmail.com', newEmailAgain: 'userUpdate@gmail.com' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.success).toBe(true)
    await fetchSpy.mockRestore()
  })

  test('success patch email req send client  /v1/accounts/:accountId/users/:id/email', async () => {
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
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email`).set('authorization', 'Bearer ' + token).send({ newEmail: 'userUpdate@gmail.com', newEmailAgain: 'userUpdate@gmail.com' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.success).toBe(true)
    await fetchSpy.mockRestore()
  })

  test('patch email required password req send  /v1/accounts/:accountId/users/:id/email', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email`).set('authorization', 'Bearer ' + token).send({ newEmail: 'userUpdate@gmail.com', newEmailAgain: 'userUpdate@gmail.com' })

    expect(res.body.status).toBe(405)
    expect(res.body.error.message).toBe('Password is required to change the email for this account. Please set a password to proceed.')
    await fetchSpy.mockRestore()
  })

  test('patch email req send error email exist /v1/accounts/:accountId/users/:id/email', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email`).set('authorization', 'Bearer ' + token).send({ newEmail: 'user1@gmail.com', newEmailAgain: 'user1@gmail.com' })

    expect(res.body.status).toBe(405)
  })

  test('patch email req send error email don\'t match /v1/accounts/:accountId/users/:id/email', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email`).set('authorization', 'Bearer ' + token).send({ newEmail: 'userUpdate@gmail.com', newEmailAgain: 'userUpdate123@gmail.com' })

    expect(res.body.status).toBe(400)
  })

  test('update email success /v1/accounts/:accountId/users/:id/emai/v1/admins/:id/email-confirm', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'verfiy-email', user: { _id: user1._id }, account: { _id: account1._id }, newEmail: 'userUpdate@gmail.com' }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email-confirm`)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.success).toBe(true)
  })

  test('update client email success /v1/accounts/:accountId/users/:id/emai/v1/admins/:id/email-confirm', async () => {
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
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'verfiy-email', user: { _id: user1._id }, account: { _id: account1._id }, newEmail: 'userUpdate@gmail.com' }, secrets[0])

    const res = await request(app)
      .patch(`/v1/accounts/${account1._id}/users/${user1._id}/email-confirm`)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.success).toBe(true)
  })

  test('delete admin permission needed error', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'admin', user: { _id: user1._id } }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id).set('authorization', 'Bearer ' + token).send()

    expect(res.body.status).toBe(403)
  })

  test('success get permission ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { email: 'user1@gmail.com' }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/permission/delete').set('authorization', 'Bearer ' + token)
      .send({ password: 'user1Password' })

    expect(res.body.status).toBe(200)
  })

  test('get permission error wrong Password ', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const hash2 = await bcrypt.hash('user2Password', 10)
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash2, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { email: 'user1@gmail.com' }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/permission/delete').set('authorization', 'Bearer ' + token)
      .send({ password: 'wrongPassword' })

    expect(res.body.status).toBe(401)
  })

  test('success upload profilePicture ', async () => {
    process.env.CDN_BASE_URL = process.env.TEST_STATIC_SERVER_URL
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app).post(`/v1/accounts/${account1._id}/users/${user1._id}/profile-picture`)
      .set('authorization', 'Bearer ' + token)
      .attach('profilePicture', path.join(__dirname, '..', 'helpers/testPics', 'test.png'))

    const userData = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    await server.start()
    const pic = await fetch(userData.body.result.profilePicture)
    expect(pic.status).toBe(200)
    expect(res.body.status).toBe(200)
  })

  test('upload profilePicture max file size error ', async () => {
    process.env.CDN_BASE_URL = process.env.TEST_STATIC_SERVER_URL
    process.env.MAX_FILE_SIZE = 20000

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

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
    users({ apiServer: sizeTestApp, UserModel: UserTestModel, AccountModel: AccountTestModel })
    sizeTestApp = sizeTestApp._expressServer

    const res = await request(sizeTestApp).post(`/v1/accounts/${account1._id}/users/${user1._id}/profile-picture`)
      .set('authorization', 'Bearer ' + token)
      .attach('profilePicture', path.join(__dirname, '..', 'helpers/testPics', 'test.png'))

    expect(res.body.status).toBe(413)
    expect(res.body.error.message).toBe('File size limit exceeded. Maximum file size allowed is 0.02mb')
  })

  test('success delete profilePicture ', async () => {
    process.env.CDN_BASE_URL = process.env.TEST_STATIC_SERVER_URL

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const uploadRes = await request(app).post(`/v1/accounts/${account1._id}/users/${user1._id}/profile-picture`)
      .set('authorization', 'Bearer ' + token)
      .attach('profilePicture', path.join(__dirname, '..', 'helpers/testPics', 'test.png'))

    await server.start()
    const picBeforeDelete = await fetch(uploadRes.body.result.profilePicture)
    expect(picBeforeDelete.status).toBe(200)

    const res = await request(app).delete(`/v1/accounts/${account1._id}/users/${user1._id}/profile-picture`)
      .set('authorization', 'Bearer ' + token).send()

    const pic = await fetch(uploadRes.body.result.profilePicture)
    expect(pic.status).toBe(404)
    expect(res.body.status).toBe(200)
  })

  test('success create password email user /v1/accounts/:accountId/users/:id/create-password', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', googleProfileId: 'googleProfileId', accountId: account1._id })
    await user1.save()

    const hash = await bcrypt.hash('passTest', 10)
    const token = jwt.sign({ type: 'create-password', account: { _id: account1._id }, user: { _id: user1._id }, newPassword: hash }, secrets[0])
    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/create-password')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.result.success).toBe(true)
    await fetchSpy.mockRestore()
  })

  test('success create password email client user /v1/accounts/:accountId/users/:id/create-password', async () => {
    const fetchSpy = vi.spyOn(global, 'fetch')
    fetchSpy.mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: () => Promise.resolve({ result: { success: true }, status: 200 })
    })

    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({
      email: 'user1@gmail.com',
      name: 'user1',
      googleProfileId: 'googleProfileId',
      accountId: account1._id,
      role: 'client',
      projectsAccess: [{
        projectId: mongoose.Types.ObjectId(),
        permission: 'editor'
      }]
    })
    await user1.save()

    const hash = await bcrypt.hash('passTest', 10)
    const token = jwt.sign({ type: 'create-password', account: { _id: account1._id }, user: { _id: user1._id }, newPassword: hash }, secrets[0])
    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/create-password')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.result.success).toBe(true)
    await fetchSpy.mockRestore()
  })

  test('success disconnect google provider  /v1/accounts/:accountId/users/:id/provider/:provider', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, googleProfileId: '123123' })
    await user1.save()

    const token = jwt.sign({ type: 'disconnect', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/provider/google')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success disconnect microsoft provider  /v1/accounts/:accountId/users/:id/provider/:provider', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, microsoftProfileId: '123123' })
    await user1.save()

    const token = jwt.sign({ type: 'disconnect', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/provider/microsoft')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('success disconnect github provider  /v1/accounts/:accountId/users/:id/provider/:provider', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, githubProfileId: '123123' })
    await user1.save()

    const token = jwt.sign({ type: 'disconnect', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/provider/github')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('disconnect error mising password github provider  /v1/accounts/:accountId/users/:id/provider/:provider', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, githubProfileId: '123123' })
    await user1.save()

    const token = jwt.sign({ type: 'disconnect', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/provider/github')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(405)
    expect(res.body.error.name).toBe('METHOD_NOT_ALLOWED')
    expect(res.body.error.message).toBe('Password is required')
  })

  test('success get mfa for user  /v1/accounts/:accountId/users/:id/mfa', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id + '/mfa')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.qrcode).toBeDefined()
    expect(res.body.result.secret).toBeDefined()
  })

  test('success get mfa for user already enabled /v1/accounts/:accountId/users/:id/mfa', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users/' + user1._id + '/mfa')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.enabled).toBe(true)
    expect(res.body.result.recoverySecret).toBeUndefined()
  })

  test('success confirm mfa for user /v1/accounts/:accountId/users/:id/mfa', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => {
      return true
    })
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({
      email: 'user1@gmail.com',
      name: 'user1',
      password: hash1,
      accountId: account1._id,
      twoFactor: { enabled: false, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') }
    })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .post(`/v1/accounts/${account1._id}/users/${user1._id}/mfa`)
      .set('authorization', 'Bearer ' + token)
      .send({ code: '123456' })

    expect(res.body.status).toBe(200)
    expect(res.body.result.enabled).toBe(true)
    expect(res.body.result.recoverySecret).toBeDefined()
    await mfaSpy.mockRestore()
  })

  test('success confirm mfa for user /v1/accounts/:accountId/users/:id/mfa', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({
      email: 'user1@gmail.com',
      name: 'user1',
      password: hash1,
      accountId: account1._id,
      twoFactor: { enabled: false, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') }
    })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .post(`/v1/accounts/${account1._id}/users/${user1._id}/mfa`)
      .set('authorization', 'Bearer ' + token)
      .send({ code: '123456' })

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Invalid 2FA Code')
  })

  test('success disable mfa for user /v1/accounts/:accountId/users/:id/mfa', async () => {
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => true)
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'admin' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id + '/mfa?code=123456')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.enabled).toBe(false)
    await mfaSpy.mockRestore()
  })

  test('add user to another account by account admin is forbidden  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account2._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'attacker', email: 'attacker@gmail.com', password: 'attackerPassword', role: 'admin' })

    expect(res.body.status).toBe(403)
    const users = await UserTestModel.find({ accountId: account1._id })
    expect(users.length).toBe(0)
  })

  test('add user by user with role user is forbidden  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const token = jwt.sign({ type: 'user', role: 'user', account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'user3', email: 'user3@gmail.com', password: 'user3Password', role: 'admin' })

    expect(res.body.status).toBe(403)
  })

  test('get users of another account is forbidden  /v1/accounts/:accountId/users', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account2._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/users')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('get projects of another account is forbidden  /v1/accounts/:accountId/projects-for-access', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const token = jwt.sign({ type: 'user', role: 'user', account: { _id: account2._id } }, secrets[0])

    const res = await request(app)
      .get('/v1/accounts/' + account1._id + '/projects-for-access')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('update user role in another account is forbidden  /v1/accounts/:accountId/users/:id/role', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, role: 'user' })
    await user1.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account2._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/role')
      .set('authorization', 'Bearer ' + token)
      .send({ role: 'admin' })

    expect(res.body.status).toBe(403)
  })

  test('update user name in another account is forbidden  /v1/accounts/:accountId/users/:id/name', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', role: 'admin', account: { _id: account2._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/name')
      .set('authorization', 'Bearer ' + token)
      .send({ name: 'hacked' })

    expect(res.body.status).toBe(403)
  })

  test('delete user in another account is forbidden  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'delete', user: { _id: user1._id }, account: { _id: account2._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('success delete own user with role user  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, role: 'user' })
    await user1.save()

    const token = jwt.sign({ type: 'delete', user: { _id: user1._id }, account: { _id: account1._id }, role: 'user' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(200)
  })

  test('delete other user with role user is forbidden  /v1/accounts/:accountId/users/:id', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, role: 'user' })
    await user1.save()
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash1, accountId: account1._id, role: 'user' })
    await user2.save()

    const token = jwt.sign({ type: 'delete', user: { _id: user2._id }, account: { _id: account1._id }, role: 'user' }, secrets[0])

    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id)
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('get permission for unsupported type is rejected  /v1/accounts/permission/:permissionFor', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { email: 'user1@gmail.com' }, account: { _id: account1._id } }, secrets[0])

    for (const permissionFor of ['admin', 'registration', 'login', 'invitation', 'create-password']) {
      const res = await request(app)
        .post('/v1/accounts/permission/' + permissionFor).set('authorization', 'Bearer ' + token)
        .send({ password: 'user1Password' })

      expect(res.body.status).toBe(400)
      expect(res.body.error.message).toBe('Unsupported permission')
    }
  })

  test('get permission token is scoped to the caller account  /v1/accounts/permission/:permissionFor', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()
    const hash2 = await bcrypt.hash('otherPassword', 10)
    const user2 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash2, accountId: account2._id })
    await user2.save()

    const token = jwt.sign({ type: 'user', user: { email: 'user1@gmail.com' }, account: { _id: account2._id }, role: 'admin' }, secrets[0])

    const res = await request(app)
      .post('/v1/accounts/permission/disconnect').set('authorization', 'Bearer ' + token)
      .send({ password: 'otherPassword' })

    expect(res.body.status).toBe(200)
    const decoded = jwt.verify(res.body.result.permissionToken, secrets[0])
    expect(decoded.type).toBe('disconnect')
    expect(decoded.account._id).toBe(account2._id.toString())
  })

  test('disconnect provider of another user is forbidden  /v1/accounts/:accountId/users/:id/provider/:provider', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, googleProfileId: '123123' })
    await user1.save()
    const user2 = new UserTestModel({ email: 'user2@gmail.com', name: 'user2', password: hash1, accountId: account1._id })
    await user2.save()

    const token = jwt.sign({ type: 'disconnect', user: { _id: user2._id }, account: { _id: account1._id } }, secrets[0])

    const res = await request(app)
      .patch('/v1/accounts/' + account1._id + '/users/' + user1._id + '/provider/google')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(403)
  })

  test('resend finalize registration for verified user is rejected  /v1/accounts/:accoutId/users/:userId/resend-finalize-registration', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id, verified: true })
    await user1.save()

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/resend-finalize-registration')
      .send()

    expect(res.body.status).toBe(405)
    expect(res.body.error.message).toBe('User already verified')
  })

  test('resend finalize registration for user of another account is not found  /v1/accounts/:accoutId/users/:userId/resend-finalize-registration', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()
    const account2 = new AccountTestModel({ name: 'accountExample2', urlFriendlyName: 'urlFriendlyNameExample2' })
    await account2.save()

    const hash1 = await bcrypt.hash('user1Password', 10)
    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', password: hash1, accountId: account1._id })
    await user1.save()

    const res = await request(app)
      .post('/v1/accounts/' + account2._id + '/users/' + user1._id + '/resend-finalize-registration')
      .send()

    expect(res.body.status).toBe(404)
  })

  test('resend finalize registration does not return account or user data', async () => {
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

    const res = await request(app)
      .post('/v1/accounts/' + account1._id + '/users/' + user1._id + '/resend-finalize-registration')
      .send()

    expect(res.body.status).toBe(200)
    expect(res.body.result.success).toBe(true)
    expect(res.body.result.newAccount).toBeUndefined()
    expect(res.body.result.newUser).toBeUndefined()
    await fetchSpy.mockRestore()
  })

  test('disable mfa by the user without a valid code is rejected  /v1/accounts/:accountId/users/:id/mfa', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])
    const res = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id + '/mfa')
      .set('authorization', 'Bearer ' + token)
      .send()

    expect(res.body.status).toBe(400)
    expect(res.body.error.message).toBe('Invalid 2FA Code')
    const stored = await UserTestModel.findById(user1._id)
    expect(stored.twoFactor.enabled).toBe(true)
  })

  test('disable mfa by the user with a valid code  /v1/accounts/:accountId/users/:id/mfa', async () => {
    const account1 = new AccountTestModel({ name: 'accountExample1', urlFriendlyName: 'urlFriendlyNameExample1' })
    await account1.save()

    const user1 = new UserTestModel({ email: 'user1@gmail.com', name: 'user1', accountId: account1._id, twoFactor: { enabled: true, secret: encrypt('secret'), recoverySecret: encrypt('recoveryCode') } })
    await user1.save()

    const token = jwt.sign({ type: 'user', user: { _id: user1._id }, account: { _id: account1._id } }, secrets[0])
    const mfaSpy = vi.spyOn(mfa, 'validate').mockImplementation(() => true)
    const withCode = await request(app)
      .delete('/v1/accounts/' + account1._id + '/users/' + user1._id + '/mfa?code=123456')
      .set('authorization', 'Bearer ' + token)
      .send()
    await mfaSpy.mockRestore()
    expect(withCode.body.status).toBe(200)
    expect(withCode.body.result.enabled).toBe(false)
  })
})
