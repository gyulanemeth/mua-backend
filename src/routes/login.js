import crypto from 'crypto'
import { list, readOne, patchOne } from 'mongoose-crudl'
import jwt from 'jsonwebtoken'
import allowAccessTo from 'bearer-jwt-auth'
import { AuthenticationError, MethodNotAllowedError, ValidationError, TooManyRequestsError } from 'standard-api-errors'
import passport from 'passport'
import verifyAndUpgradePassword from '../helpers/verifyAndUpgradePassword.js'
import mfa from '../helpers/mfa.js'
import { decrypt } from '../helpers/decryptEncryptHandler.js'
import captcha from '../helpers/captcha.js'
import turnstile from '../helpers/turnstile.js'

export default ({
  apiServer, UserModel, AccountModel, SystemAdminModel, hooks
}) => {
  const secrets = process.env.SECRETS.split(' ')
  const failedTwoFactor = {}
  const failedLoginCodes = {}
  const hashLoginCode = (email, code) => crypto.createHmac('sha256', secrets[0]).update(`${email}:${code}`).digest('hex')
  const sendLoginCode = async (email, accounts) => {
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0')
    if (accounts.length) {
      await sendLogin(email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_CODE, { code })
    }
    const codeToken = jwt.sign({ type: 'login-code', email, accounts, codeHash: hashLoginCode(email, code) }, secrets[0], { expiresIn: '15m' })
    return { status: 201, result: { success: true, codeToken } }
  }
  const encodeState = (data) => jwt.sign({ type: 'provider-state', data }, secrets[0], { expiresIn: '15m' })
  const decodeState = (state) => {
    try {
      const decoded = jwt.verify(state, secrets[0])
      return decoded.type === 'provider-state' ? decoded.data : null
    } catch (e) {
      return null
    }
  }

  const validateCaptcha = async (req) => {
    if (req.body.turnstileToken) {
      const valid = await turnstile.validate(req.body.turnstileToken)
      if (!valid) {
        throw new ValidationError('Security check failed. Please try again.')
      }
    } else {
      const valid = await captcha.validate(secrets, { text: req.body.captchaText, probe: req.body.captchaProbe })
      if (!valid) {
        throw new ValidationError('Invalid CAPTCHA. Please try again.')
      }
    }
  }
  const sendLogin = async (email, transactionalId, data) => {
    const response = await fetch(process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer ' + process.env.BLUEFOX_API_KEY
      },
      body: JSON.stringify({
        email,
        transactionalId,
        data
      })
    })
    const res = await response.json()
    if (res.status !== 200) {
      const error = new Error(res.error.message)
      error.status = res.status
      error.name = res.error.name
      throw error
    }
    return res
  }

  const sendRegistration = async (email, transactionalId, token) => {
    const response = await fetch(process.env.BLUEFOX_TRANSACTIONAL_EMAIL_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer ' + process.env.BLUEFOX_API_KEY
      },
      body: JSON.stringify({
        email,
        transactionalId,
        data: { link: `${process.env.APP_URL}accounts/finalize-registration?token=${token}` }
      })
    })
    const res = await response.json()
    if (res.status !== 200) {
      const error = new Error(res.error.message)
      error.status = res.status
      error.name = res.error.name
      throw error
    }
    return res
  }

  async function providerLoginCallback (provider, user, data) {
    const userParams = {
      email: user.email,
      accountId: data.account._id
    }
    switch (provider) {
      case 'google':
        userParams.googleProfileId = user.id
        break
      case 'microsoft':
        userParams.microsoftProfileId = user.id
        break
      case 'github':
        userParams.githubProfileId = user.id
        break
    }
    try {
      const findUser = await list(UserModel, userParams)
      if (findUser.result.count !== 1) {
        throw new AuthenticationError('Authentication failed')
      }
      const twoFactor = findUser.result.items[0].twoFactor?.enabled
      const token = jwt.sign({
        type: twoFactor ? '2fa-login' : 'login',
        user: {
          _id: findUser.result.items[0]._id,
          email: findUser.result.items[0].email
        },
        account: {
          _id: data.account._id
        }
      }, secrets[0], { expiresIn: '24h' })
      return `${process.env.APP_URL}provider-auth?${twoFactor ? 'twoFactorLoginToken' : 'loginToken'}=${token}`
    } catch (error) {
      return `${process.env.APP_URL}provider-auth?failed=${error.name}`
    }
  }

  async function providerLoginAdminCallback (user) {
    const userParams = {
      email: user.email
    }
    userParams.googleProfileId = user.id
    try {
      const findAdmin = await list(SystemAdminModel, userParams)
      if (findAdmin.result.count !== 1) {
        throw new AuthenticationError('Authentication failed')
      }
      const twoFactor = findAdmin.result.items[0].twoFactor?.enabled
      const token = jwt.sign({
        type: twoFactor ? '2fa-login' : 'login',
        user: {
          _id: findAdmin.result.items[0]._id,
          email: findAdmin.result.items[0].email
        }
      }, secrets[0], { expiresIn: '24h' })
      return `${process.env.APP_URL}provider-auth?${twoFactor ? 'adminTwoFactorLoginToken' : 'adminLoginToken'}=${token}`
    } catch (error) {
      return `${process.env.APP_URL}provider-auth?failed=${error.name}`
    }
  }

  async function providerLinkCallback (provider, user, data) {
    const userBody = {}
    switch (provider) {
      case 'google':
        userBody.googleProfileId = user.id
        break
      case 'microsoft':
        userBody.microsoftProfileId = user.id
        break
      case 'github':
        userBody.githubProfileId = user.id
        break
    }
    try {
      await patchOne(UserModel, { id: data.user._id, accountId: data.account._id, email: user.email }, userBody)
      return `${process.env.APP_URL}provider-auth?success=true`
    } catch (error) {
      return `${process.env.APP_URL}provider-auth?failed=${error.name}`
    }
  }

  async function providerLinkAdminCallback (admin, data) {
    const adminBody = {}
    adminBody.googleProfileId = admin.id
    try {
      await patchOne(SystemAdminModel, { id: data.user._id, email: admin.email }, adminBody)
      return `${process.env.APP_URL}provider-auth?success=true`
    } catch (error) {
      return `${process.env.APP_URL}provider-auth?failed=${error.name}`
    }
  }

  async function providerCreateCallback (provider, user, data) {
    let payload = {}
    try {
      if (data.user && data.account) {
        const userBody = {}
        switch (provider) {
          case 'google':
            userBody.googleProfileId = user.id
            break
          case 'microsoft':
            userBody.microsoftProfileId = user.id
            break
          case 'github':
            userBody.githubProfileId = user.id
            break
        }
        const userData = await patchOne(UserModel, { id: data.user._id, accountId: data.account._id, email: user.email }, { ...userBody, name: user.name, profilePicture: user.profilePicture, verified: true }) // solve static googleProfileId
        if (!data.user.verified && userData.result.role !== 'client') {
          hooks?.createNewUser?.post({ accountId: data.account._id, name: userData.result.name, email: userData.result.email })
        }
        payload = {
          type: 'login',
          user: {
            _id: userData.result._id,
            email: userData.result.email
          },
          account: {
            _id: data.account._id
          }
        }
      } else {
        payload = {
          type: 'provider-signup',
          provider,
          user
        }
      }
      const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      return `${process.env.APP_URL}provider-auth?${payload.type === 'login' ? 'loginToken' : 'userData'}=${token}`
    } catch (error) {
      return `${process.env.APP_URL}provider-auth?failed=${error.name}`
    }
  }

  async function providerCallback (req, provider) {
    let redirect
    try {
      await new Promise((resolve) => {
        passport.authenticate(provider, { session: false, callbackURL: process.env.PROVIDER_USER_CALL_BACK_URL }, async (err, user) => {
          const state = req.query.state
          const data = decodeState(state)
          if (err || !user || !data) {
            redirect = `${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`
            return resolve()
          }
          if (data.type === 'login') {
            redirect = await providerLoginCallback(provider, user, data)
          } else if (data.type === 'link') {
            redirect = await providerLinkCallback(provider, user, data)
          } else if (data.type === 'create') {
            redirect = await providerCreateCallback(provider, user, data)
          }
          resolve()
        })(req)
      })
      return { redirect }
    } catch (error) {
      redirect = `${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`
      return { redirect }
    }
  }

  async function providerAdminCallback (req, provider) {
    let redirect
    try {
      await new Promise((resolve) => {
        passport.authenticate(provider, { session: false, callbackURL: process.env.PROVIDER_ADMIN_CALL_BACK_URL }, async (err, user, info) => {
          const state = req.query.state
          const data = decodeState(state)
          if (err || !user || !data) {
            redirect = `${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`
            return resolve()
          }
          if (data.type === 'login') {
            redirect = await providerLoginAdminCallback(user, data)
          } else if (data.type === 'link') {
            redirect = await providerLinkAdminCallback(user, data)
          }
          resolve()
        })(req)
      })
      return { redirect }
    } catch (error) {
      redirect = `${process.env.APP_URL}provider-auth?failed=AUTHENTICATION_ERROR`
      return { redirect }
    }
  }

  apiServer.post('/v1/accounts/:id/login', async req => {
    const data = allowAccessTo(req, secrets, [{ type: 'login' }])
    const findUser = await list(UserModel, { email: data.user.email, accountId: req.params.id }, req.query)
    const checkPass = await verifyAndUpgradePassword(findUser.result.items[0], req.body.password, UserModel)
    if (!checkPass) {
      throw new AuthenticationError('Invalid email or password')
    }
    if (!findUser.result.items[0].verified) {
      const payload = {
        type: 'registration',
        user: {
          _id: findUser.result.items[0]._id,
          email: findUser.result.items[0].email
        },
        account: {
          _id: req.params.id
        }
      }
      const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      await sendRegistration(findUser.result.items[0].email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION, token)
      throw new MethodNotAllowedError('Please verify your email')
    }
    const getAccount = await readOne(AccountModel, { id: req.params.id }, req.query)

    const payload = {
      type: 'login',
      user: {
        _id: findUser.result.items[0]._id,
        email: findUser.result.items[0].email
      },
      account: {
        _id: getAccount.result._id
      }
    }

    if (findUser.result.items[0].twoFactor?.enabled) {
      payload.type = '2fa-login'
      const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      return {
        status: 200,
        result: {
          twoFactorLoginToken: token
        }
      }
    }

    const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/accounts/:id/login/url-friendly-name', async req => {
    let getAccount
    let findUser
    try {
      getAccount = await list(AccountModel, { urlFriendlyName: req.params.id }, req.query)
      findUser = await list(UserModel, { email: String(req.body.email), accountId: getAccount.result.items[0]._id }, req.query)
      const checkPass = await verifyAndUpgradePassword(findUser.result.items[0], req.body.password, UserModel)
      if (!getAccount.result.count || !checkPass) {
        throw new Error()
      }
    } catch (error) {
      throw new AuthenticationError('Invalid urlFriendlyName, email or password ')
    }
    if (!findUser.result.items[0].verified) {
      const payload = {
        type: 'registration',
        user: {
          _id: findUser.result.items[0]._id,
          email: findUser.result.items[0].email
        },
        account: {
          _id: getAccount.result.items[0]._id
        }
      }
      if (findUser.result.items[0].role === 'client') {
        payload.projectsAccess = {}
        findUser.result.items[0].projectsAccess.forEach(ele => {
          payload.projectsAccess[ele.projectId] = ele.permission
        })
      }
      const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      await sendRegistration(findUser.result.items[0].email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION, token)
      throw new MethodNotAllowedError('Please verify your email')
    }
    const payload = {
      type: 'login',
      user: {
        _id: findUser.result.items[0]._id,
        email: findUser.result.items[0].email
      },
      account: {
        _id: getAccount.result.items[0]._id
      }
    }
    if (findUser.result.items[0].role === 'client') {
      payload.projectsAccess = {}
      findUser.result.items[0].projectsAccess.forEach(ele => {
        payload.projectsAccess[ele.projectId] = ele.permission
      })
    }

    if (findUser.result.items[0].twoFactor?.enabled) {
      payload.type = '2fa-login'
      const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      return {
        status: 200,
        result: {
          twoFactorLoginToken: token
        }
      }
    }

    const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/accounts/:id/login/url-friendly-name/magic-link', async req => {
    await validateCaptcha(req)
    const email = String(req.body.email).toLowerCase()
    let getAccount
    let findUser
    try {
      getAccount = await list(AccountModel, { urlFriendlyName: req.params.id })
      findUser = await list(UserModel, { email, accountId: getAccount.result.items[0]._id })
      if (!getAccount.result.count || !findUser.result.count) {
        throw new Error()
      }
    } catch (error) {
      if (req.body.withCode) {
        return sendLoginCode(email, [])
      }
      return { status: 201, result: { success: true } }
    }
    if (req.body.withCode) {
      return sendLoginCode(email, [{ _id: getAccount.result.items[0]._id, name: getAccount.result.items[0].name, urlFriendlyName: getAccount.result.items[0].urlFriendlyName, logo: getAccount.result.items[0].logo }])
    }
    const magicLinkPayload = {
      type: 'magic-link',
      user: {
        _id: findUser.result.items[0]._id,
        email
      },
      account: {
        _id: getAccount.result.items[0]._id
      }
    }
    const magicToken = jwt.sign(magicLinkPayload, secrets[0], { expiresIn: '15m' })
    const info = await sendLogin(email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_MAGIC_LINK, {
      link: `${process.env.APP_URL}accounts/login/magic-link/verify?token=${magicToken}`
    })
    return {
      status: 201,
      result: {
        success: true,
        info: info.result.info
      }
    }
  })

  apiServer.post('/v1/accounts/login', async req => {
    await validateCaptcha(req)
    req.body.email = String(req.body.email).toLowerCase()
    const findUserIds = await list(UserModel, { email: req.body.email }, { select: { accountId: 1 }, limit: 'unlimited' })
    if (req.body.withCode) {
      const accountIds = findUserIds.result.items.map(item => item.accountId.toString())
      const codeAccounts = await list(AccountModel, {}, { filter: { _id: { $in: accountIds } }, select: { name: 1, urlFriendlyName: 1, logo: 1, _id: 1 }, limit: 'unlimited' })
      return sendLoginCode(req.body.email, codeAccounts.result.items)
    }
    if (findUserIds.result.count === 0) {
      return { status: 201, result: { success: true } }
    }

    if (findUserIds.result.count === 1) {
      const magicLinkPayload = {
        type: 'magic-link',
        user: {
          _id: findUserIds.result.items[0]._id,
          email: req.body.email
        },
        account: {
          _id: findUserIds.result.items[0].accountId
        }
      }
      const magicToken = jwt.sign(magicLinkPayload, secrets[0], { expiresIn: '15m' })
      const info = await sendLogin(req.body.email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_MAGIC_LINK, {
        link: `${process.env.APP_URL}accounts/login/magic-link/verify?token=${magicToken}`
      })
      return {
        status: 201,
        result: {
          success: true,
          singleAccount: true,
          info: info.result.info
        }
      }
    }

    const ids = findUserIds.result.items.map(item => item.accountId.toString())
    const getAccounts = await list(AccountModel, {}, { filter: { _id: { $in: ids } }, select: { name: 1, urlFriendlyName: 1, logo: 1, _id: 1, createdAt: 1, updatedAt: 1 }, limit: 'unlimited' })
    const payload = {
      type: 'login',
      user: {
        email: req.body.email
      },
      accounts:
        getAccounts.result.items
    }
    const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
    const info = await sendLogin(req.body.email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_LOGIN_SELECT, { link: `${process.env.APP_URL}accounts/login-select?token=${token}` })
    return {
      status: 201,
      result: {
        success: true,
        info: info.result.info
      }
    }
  })

  apiServer.post('/v1/accounts/login/code', async req => {
    const data = allowAccessTo(req, secrets, [{ type: 'login-code' }])
    const attempts = failedLoginCodes[data.email] || { count: 0, at: 0 }
    if (attempts.count >= 5 && Date.now() - attempts.at < 15 * 60 * 1000) {
      throw new TooManyRequestsError('Too many invalid codes. Please try again later.')
    }
    if (!data.accounts.length || hashLoginCode(data.email, String(req.body.code)) !== data.codeHash) {
      failedLoginCodes[data.email] = { count: attempts.count + 1, at: Date.now() }
      throw new AuthenticationError('Invalid code')
    }
    delete failedLoginCodes[data.email]
    const token = jwt.sign({ type: 'login', user: { email: data.email }, accounts: data.accounts }, secrets[0], { expiresIn: '24h' })
    return { status: 200, result: { loginToken: token } }
  })

  apiServer.post('/v1/accounts/:id/login/magic-link/verify', async req => {
    const data = allowAccessTo(req, secrets, [{ type: 'magic-link' }])
    if (data.account._id.toString() !== req.params.id) {
      throw new AuthenticationError('Invalid token')
    }
    const findUser = await list(UserModel, { email: data.user.email, accountId: req.params.id })
    if (findUser.result.count === 0) {
      throw new AuthenticationError('Invalid email')
    }
    if (!findUser.result.items[0].verified) {
      const payload = {
        type: 'registration',
        user: {
          _id: findUser.result.items[0]._id,
          email: findUser.result.items[0].email
        },
        account: {
          _id: req.params.id
        }
      }
      const regToken = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      await sendRegistration(findUser.result.items[0].email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION, regToken)
      throw new MethodNotAllowedError('Please verify your email')
    }
    const getAccount = await readOne(AccountModel, { id: req.params.id })
    const loginPayload = {
      type: 'login',
      user: {
        _id: findUser.result.items[0]._id,
        email: findUser.result.items[0].email
      },
      account: {
        _id: getAccount.result._id
      }
    }
    if (findUser.result.items[0].twoFactor?.enabled) {
      loginPayload.type = '2fa-login'
      const token = jwt.sign(loginPayload, secrets[0], { expiresIn: '24h' })
      return {
        status: 200,
        result: {
          twoFactorLoginToken: token
        }
      }
    }
    const token = jwt.sign(loginPayload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/accounts/:id/login/select', async req => {
    const data = allowAccessTo(req, secrets, [{ type: 'login' }])
    if (!data.accounts) {
      throw new AuthenticationError('Invalid token')
    }
    const accountInToken = data.accounts.find(a => a._id.toString() === req.params.id)
    if (!accountInToken) {
      throw new AuthenticationError('Invalid account')
    }
    const findUser = await list(UserModel, { email: data.user.email, accountId: req.params.id })
    if (findUser.result.count === 0) {
      throw new AuthenticationError('Invalid email')
    }
    if (!findUser.result.items[0].verified) {
      const payload = {
        type: 'registration',
        user: {
          _id: findUser.result.items[0]._id,
          email: findUser.result.items[0].email
        },
        account: {
          _id: req.params.id
        }
      }
      const regToken = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      await sendRegistration(findUser.result.items[0].email, process.env.BLUEFOX_TEMPLATE_ID_ACCOUNT_FINALIZE_REGISTRATION, regToken)
      throw new MethodNotAllowedError('Please verify your email')
    }
    const getAccount = await readOne(AccountModel, { id: req.params.id })
    const loginPayload = {
      type: 'login',
      user: {
        _id: findUser.result.items[0]._id,
        email: findUser.result.items[0].email
      },
      account: {
        _id: getAccount.result._id
      }
    }
    if (findUser.result.items[0].twoFactor?.enabled) {
      loginPayload.type = '2fa-login'
      const token = jwt.sign(loginPayload, secrets[0], { expiresIn: '24h' })
      return {
        status: 200,
        result: {
          twoFactorLoginToken: token
        }
      }
    }
    const token = jwt.sign(loginPayload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/accounts/mfa-login', async req => {
    const data = allowAccessTo(req, secrets, [{ type: '2fa-login' }])
    const attempts = failedTwoFactor[data.user._id] || { count: 0, at: 0 }
    if (attempts.count >= 5 && Date.now() - attempts.at < 15 * 60 * 1000) {
      throw new TooManyRequestsError('Too many invalid 2FA codes. Please try again later.')
    }
    const user = await readOne(UserModel, { id: data.user._id })
    let ok = false
    if (req.body.recoveryCode && req.body.recoveryCode === decrypt(user.result.twoFactor?.recoverySecret)) {
      await patchOne(UserModel, { id: user.result._id }, { twoFactor: { ...user.result.twoFactor /* c8 ignore next */ || {}, enabled: false } })
      ok = true
    } else if (req.body.code) {
      ok = mfa.validate({ code: req.body.code, secret: decrypt(user.result.twoFactor?.secret), window: 1 })
    }
    if (!ok) {
      failedTwoFactor[data.user._id] = { count: attempts.count + 1, at: Date.now() }
      throw new AuthenticationError('Invalid 2FA Code')
    }
    delete failedTwoFactor[data.user._id]
    const payload = {
      type: 'login',
      user: data.user,
      account: data.account
    }
    const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/system-admins/mfa-login', async req => {
    const data = allowAccessTo(req, secrets, [{ type: '2fa-login' }])
    const attempts = failedTwoFactor[data.user._id] || { count: 0, at: 0 }
    if (attempts.count >= 5 && Date.now() - attempts.at < 15 * 60 * 1000) {
      throw new TooManyRequestsError('Too many invalid 2FA codes. Please try again later.')
    }
    const user = await readOne(SystemAdminModel, { id: data.user._id })
    let ok = false
    if (req.body.recoveryCode && req.body.recoveryCode === decrypt(user.result.twoFactor?.recoverySecret)) {
      await patchOne(SystemAdminModel, { id: user.result._id }, { twoFactor: { ...user.result.twoFactor /* c8 ignore next */ || {}, enabled: false } })
      ok = true
    } else if (req.body.code) {
      ok = mfa.validate({ code: req.body.code, secret: decrypt(user.result.twoFactor?.secret), window: 1 })
    }
    if (!ok) {
      failedTwoFactor[data.user._id] = { count: attempts.count + 1, at: Date.now() }
      throw new AuthenticationError('Invalid 2FA Code')
    }
    delete failedTwoFactor[data.user._id]
    const payload = {
      type: 'login',
      user: data.user
    }
    const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/system-admins/login', async req => {
    req.body.email = String(req.body.email).toLowerCase()
    const findUser = await list(SystemAdminModel, { email: req.body.email })
    const checkPass = await verifyAndUpgradePassword(findUser.result.items[0], req.body.password, SystemAdminModel)
    if (!checkPass) {
      throw new AuthenticationError('Invalid email or password')
    }

    const payload = {
      type: 'login',
      user: {
        _id: findUser.result.items[0]._id,
        email: findUser.result.items[0].email
      }
    }

    if (findUser.result.items[0].twoFactor?.enabled) {
      payload.type = '2fa-login'
      const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
      return {
        status: 200,
        result: {
          twoFactorLoginToken: token
        }
      }
    }

    const token = jwt.sign(payload, secrets[0], { expiresIn: '24h' })
    return {
      status: 200,
      result: {
        loginToken: token
      }
    }
  })

  apiServer.post('/v1/accounts/:id/login/provider/:provider', async req => {
    if (!['google', 'github', 'microsoft'].includes(req.params.provider)) {
      throw new ValidationError('Unsupported provider')
    }
    const getAccount = await readOne(AccountModel, { id: req.params.id })
    const state = encodeState({ type: 'login', account: { _id: getAccount.result._id } })
    let url
    const mockRes = {
      redirect: (value) => {
        url = value
      },
      statusCode: 200,
      setHeader: (header, value) => {
        if (header === 'Location') {
          url = value
        }
      },
      end: () => { }
    }
    passport.authenticate(req.params.provider, { scope: ['profile', 'email'], state, callbackURL: process.env.PROVIDER_USER_CALL_BACK_URL })(req, mockRes, (ele) => { console.log(ele) })
    return {
      status: 200,
      result: {
        redirectUrl: url
      }
    }
  })

  apiServer.post('/v1/accounts/:accountId/users/:id/link/provider/:provider', async req => {
    const providers = []
    if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
      providers.push('google')
    }
    if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
      providers.push('github')
    }
    if (process.env.MICROSOFT_CLIENT_ID && process.env.MICROSOFT_CLIENT_SECRET) {
      providers.push('microsoft')
    }
    if (!providers.includes(req.params.provider)) {
      throw new ValidationError('Unsupported provider')
    }
    allowAccessTo(req, secrets, [{ type: 'user', user: { _id: req.params.id }, account: { _id: req.params.accountId } }])
    const getAccount = await readOne(AccountModel, { id: req.params.accountId })
    const getUser = await readOne(UserModel, { id: req.params.id, accountId: req.params.accountId }, { select: { password: 0, googleProfileId: 0, microsoftProfileId: 0, githubProfileId: 0 } })
    const state = encodeState({ type: 'link', account: { _id: getAccount.result._id }, user: { _id: getUser.result._id } })
    let url
    const mockRes = {
      redirect: (value) => {
        url = value
      },
      statusCode: 200,
      setHeader: (header, value) => {
        if (header === 'Location') {
          url = value
        }
      },
      end: () => { }
    }
    passport.authenticate(req.params.provider, { scope: ['profile', 'email'], state, callbackURL: process.env.PROVIDER_USER_CALL_BACK_URL })(req, mockRes, (ele) => { console.log(ele) })
    return {
      status: 200,
      result: {
        redirectUrl: url
      }
    }
  })

  apiServer.post('/v1/accounts/create-account/provider/:provider', async req => {
    const providers = []
    if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
      providers.push('google')
    }
    if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
      providers.push('github')
    }
    if (process.env.MICROSOFT_CLIENT_ID && process.env.MICROSOFT_CLIENT_SECRET) {
      providers.push('microsoft')
    }
    if (!providers.includes(req.params.provider)) {
      throw new ValidationError('Unsupported provider')
    }
    const data = {
      type: 'create'
    }
    if (req.body.accountId && req.body.userId) {
      const getAccount = await readOne(AccountModel, { id: req.body.accountId })
      const getUser = await readOne(UserModel, { id: req.body.userId, accountId: req.body.accountId }, { select: { password: 0, googleProfileId: 0, microsoftProfileId: 0, githubProfileId: 0 } })
      data.account = { _id: getAccount.result._id, name: getAccount.result.name, urlFriendlyName: getAccount.result.urlFriendlyName }
      data.user = { _id: getUser.result._id, verified: getUser.result.verified }
    }
    const state = encodeState(data)
    let url
    const mockRes = {
      redirect: (value) => {
        url = value
      },
      statusCode: 200,
      setHeader: (header, value) => {
        if (header === 'Location') {
          url = value
        }
      },
      end: () => { }
    }
    passport.authenticate(req.params.provider, { scope: ['profile', 'email'], state, callbackURL: process.env.PROVIDER_USER_CALL_BACK_URL })(req, mockRes, (ele) => { console.log(ele) })
    return {
      status: 200,
      result: {
        redirectUrl: url
      }
    }
  })

  apiServer.post('/v1/system-admins/login/provider', async req => {
    if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
      throw new ValidationError('Unsupported provider')
    }

    const state = encodeState({ type: 'login' })
    let url
    const mockRes = {
      redirect: (value) => {
        url = value
      },
      statusCode: 200,
      setHeader: (header, value) => {
        if (header === 'Location') {
          url = value
        }
      },
      end: () => { }
    }
    passport.authenticate('google', { scope: ['profile', 'email'], state, callbackURL: process.env.PROVIDER_ADMIN_CALL_BACK_URL })(req, mockRes, (ele) => { console.log(ele) })
    return {
      status: 200,
      result: {
        redirectUrl: url
      }
    }
  })

  apiServer.post('/v1/system-admins/:id/link', async req => {
    if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
      throw new ValidationError('Unsupported provider')
    }
    allowAccessTo(req, secrets, [{ type: 'admin', user: { _id: req.params.id } }])
    const getAdmin = await readOne(SystemAdminModel, { id: req.params.id }, { select: { password: 0, googleProfileId: 0 } })
    const state = encodeState({ type: 'link', user: { _id: getAdmin.result._id } })
    let url
    const mockRes = {
      redirect: (value) => {
        url = value
      },
      statusCode: 200,
      setHeader: (header, value) => {
        if (header === 'Location') {
          url = value
        }
      },
      end: () => { }
    }
    passport.authenticate('google', { scope: ['profile', 'email'], state, callbackURL: process.env.PROVIDER_ADMIN_CALL_BACK_URL })(req, mockRes, (ele) => { console.log(ele) })
    return {
      status: 200,
      result: {
        redirectUrl: url
      }
    }
  })

  apiServer.get('/v1/accounts/provider/google/callback', async req => {
    return providerCallback(req, 'google')
  })

  apiServer.get('/v1/system-admins/provider/google/callback', async req => {
    return providerAdminCallback(req, 'google')
  })

  apiServer.get('/v1/accounts/provider/microsoft/callback', async req => {
    return providerCallback(req, 'microsoft')
  })

  apiServer.get('/v1/accounts/provider/github/callback', async req => {
    return providerCallback(req, 'github')
  })
}
