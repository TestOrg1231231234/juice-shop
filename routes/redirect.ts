/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = query.to as string

    // Validate URL input
    if (!toUrl || typeof toUrl !== 'string') {
      res.status(400)
      next(new Error('Invalid redirect URL'))
      return
    }

    // Validate the redirect URL is safe
    if (!isValidRedirectUrl(toUrl)) {
      res.status(400)
      next(new Error('Invalid redirect URL'))
      return
    }

    if (security.isRedirectAllowed(toUrl)) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      res.redirect(toUrl)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
}

function isValidRedirectUrl (url: string): boolean {
  const trimmedUrl = url.trim()

  // Allow relative URLs (safe - same origin)
  if (!trimmedUrl.includes('://')) {
    // Ensure it doesn't try to abuse protocol-relative URLs
    if (trimmedUrl.startsWith('//')) {
      return false
    }
    return true
  }

  // For absolute URLs, parse and validate
  try {
    const parsedUrl = new URL(trimmedUrl)

    // Only allow http and https protocols
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    // Validate against allowlist - URL must start with an allowed URL
    let isAllowed = false
    for (const allowedUrl of security.redirectAllowlist) {
      // Ensure the URL starts with the allowed URL (exact domain match)
      if (trimmedUrl.startsWith(allowedUrl)) {
        // Additional check: ensure the character after the allowed URL is a valid path separator or end of string
        const charAfterPrefix = trimmedUrl.charAt(allowedUrl.length)
        if (charAfterPrefix === '' || charAfterPrefix === '/' || charAfterPrefix === '?' || charAfterPrefix === '#') {
          isAllowed = true
          break
        }
      }
    }

    return isAllowed
  } catch (error) {
    // Invalid URL format
    return false
  }
}

function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !utils.startsWith(toUrl, allowedUrl)
  }
  return unintended
}
