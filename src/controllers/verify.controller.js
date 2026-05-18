const User = require('../models/User');
const { successResponse, errorResponse } = require('../utils/response');
const { generateHash, generateDynamicHash } = require('../services/hash.service');
const { getHashFromBlockchain } = require('../services/blockchain.service');

// Verify QR code data (static hash verification)
const verifyIdentity = async (req, res) => {
  try {
    const { user_id, scanned_hash } = req.body;

    if (!user_id || !scanned_hash) {
      return errorResponse(res, 'User ID and scanned hash are required');
    }

    // Find user in database
    const user = await User.findOne({ user_id });

    if (!user) {
      return errorResponse(res, 'User not found', 404);
    }

    // Recompute hash from current data
    const recomputedHash = generateHash(user.toObject());

    // Step 1: Compare scanned hash with recomputed hash (QR tampering check)
    if (scanned_hash !== recomputedHash) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'QR code has been tampered with',
        user_id,
        userName: user.name,
        recomputedHash,
        scannedHash: scanned_hash,
        details: 'The hash in the QR code does not match the current user data'
      });
    }

    // Step 2: Fetch hash from blockchain
    let blockchainHash;
    try {
      blockchainHash = await getHashFromBlockchain(user_id);
    } catch (error) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'User data not found on blockchain',
        user_id,
        userName: user.name,
        details: 'No hash has been stored on blockchain for this user'
      });
    }

    // Check if blockchain hash is empty
    if (!blockchainHash || blockchainHash === '' || blockchainHash === '0x') {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'User not registered on blockchain',
        user_id,
        userName: user.name,
        details: 'User hash has not been stored on blockchain yet'
      });
    }

    // Step 3: Compare recomputed hash with blockchain hash (database tampering check)
    if (recomputedHash !== blockchainHash) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'Database tampering detected',
        user_id,
        userName: user.name,
        recomputedHash,
        blockchainHash,
        details: 'Current user data does not match the blockchain record'
      });
    }

    // All checks passed - verification successful
    return successResponse(res, 'Verification successful', {
      verified: true,
      reason: 'All verification checks passed',
      user_id,
      userName: user.name,
      recomputedHash,
      blockchainHash,
      scannedHash: scanned_hash,
      details: 'User identity verified successfully'
    });

  } catch (error) {
    return errorResponse(res, `Verification failed: ${error.message}`, 500);
  }
};

// Verify timestamp-based dynamic QR code (time-bound verification)
const verifyTimestamp = async (req, res) => {
  try {
    const { user_id, timestamp, dynamic_hash } = req.body;

    if (!user_id || !timestamp || !dynamic_hash) {
      return errorResponse(res, 'user_id, timestamp, and dynamic_hash are required');
    }

    // Fetch user from MongoDB
    const user = await User.findOne({ user_id });

    if (!user) {
      return errorResponse(res, 'User not found', 404);
    }

    // Fetch hash stored on blockchain
    let blockchainHash;

    try {
      blockchainHash = await getHashFromBlockchain(user_id);
    } catch (error) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'User data not found on blockchain',
        user_id,
        userName: user.name
      });
    }

    if (!blockchainHash || blockchainHash === '' || blockchainHash === '0x') {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'User not registered on blockchain',
        user_id,
        userName: user.name
      });
    }

    // Recompute hash from MongoDB data
    const recomputedHash = generateHash(user.toObject());

    // Check database tampering
    if (recomputedHash !== blockchainHash) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'Database tampering detected',
        user_id,
        userName: user.name
      });
    }

    // Check QR expiry
    const currentTime = Math.floor(Date.now() / 1000);
    const timeDifference = currentTime - timestamp;

    if (timeDifference > 30) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'QR code expired',
        user_id,
        userName: user.name
      });
    }

    // Recompute dynamic hash
    const expectedDynamicHash = generateDynamicHash(blockchainHash, timestamp);

    // Check QR tampering
    if (expectedDynamicHash !== dynamic_hash) {
      return successResponse(res, 'Verification failed', {
        verified: false,
        reason: 'QR code tampered',
        user_id,
        userName: user.name
      });
    }

    // Success
    return successResponse(res, 'Verification successful', {
      verified: true,
      user_id,
      userName: user.name,
      details: 'User identity verified successfully'
    });

  } catch (error) {
    return errorResponse(res, `Verification failed: ${error.message}`, 500);
  }
};

module.exports = { verifyIdentity, verifyTimestamp };
