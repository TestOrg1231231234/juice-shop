/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    // Resolve the base directory to an absolute path
    const baseDir = path.resolve('encryptionkeys/')
    // Resolve the requested file path to an absolute path
    const resolvedPath = path.resolve(baseDir, file)

    // Validate that the resolved path is within the base directory
    if (!resolvedPath.startsWith(baseDir + path.sep)) {
      res.status(403)
      next(new Error('Invalid file path!'))
    } else {
      res.sendFile(resolvedPath)
    }
  }
}
