const express = require('express');
const router = express.Router();
const authController = require('./authController');

router.post('/register', authController.register);
router.post('/login-step1', authController.loginStep1);
router.post('/login-step2', authController.loginStep2);
router.get('/status/:challengeToken', authController.checkStatus);

module.exports = router;