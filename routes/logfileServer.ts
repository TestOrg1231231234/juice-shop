/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveLogFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (!file.includes('/')) {
      const logDir = path.resolve('logs/')
      const requestedPath = path.resolve(logDir, file)

      // Validate that the resolved path is within the logs directory
      if (!requestedPath.startsWith(logDir + path.sep)) {
        res.status(403)
        next(new Error('Access denied'))
        return
      }

      res.sendFile(requestedPath)
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
  }
}
