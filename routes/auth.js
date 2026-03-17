var express = require("express");
var router = express.Router();
let userController = require('../controllers/users')
let { RegisterValidator, validationResult } = require('../utils/validatorHandler')
let { CheckLogin } = require('../utils/authHandler')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let { ChangePasswordValidator } = require('../utils/validatorHandler');

router.post('/register', RegisterValidator, validationResult, async function (req, res, next) {
    try {
        let newItem = await userController.CreateAnUser(
            req.body.username, req.body.password, req.body.email,
            "69af870aaa71c433fa8dda8e"
        )
        res.send(newItem);
    } catch (err) {
        res.status(400).send({ message: err.message });
    }
})
router.post('/login', async function (req, res, next) {
    try {
        let { username, password } = req.body;
        let result = await userController.FindUserByUsername(username);
        if (!result) {
            res.status(403).send("sai thong tin dang nhap");
            return;
        }
        if (result.lockTime > Date.now()) {
            res.status(404).send("ban dang bi ban");
            return;
        }
        result = await userController.CompareLogin(result, password);
        if (!result) {
            res.status(403).send("sai thong tin dang nhap");
            return;
        }
        let privateKey = fs.readFileSync('./private_key.pem', 'utf8');
        let token = jwt.sign({
            id:result._id
        }, privateKey, {
            expiresIn:'1d',
            algorithm:'RS256'
        })
        res.cookie("LOGIN_NNPTUD_S3", token, {
            maxAge: 24 * 60 * 60 * 1000,
            httpOnly: true
        })
        res.send(token)

    } catch (err) {
        res.status(400).send({ message: err.message });
    }
})
router.get('/me', CheckLogin, function (req, res, next) {
    let user = req.user;
    res.send(user)
})
router.post('/logout', CheckLogin, function (req, res, next) {
    res.cookie("LOGIN_NNPTUD_S3", "", {
        maxAge: 0,
        httpOnly: true
    })
    res.send("da logout ")
})
router.post('/change-password', CheckLogin, ChangePasswordValidator, validationResult, async function (req, res) {
        try {
            let userId = req.user.id;
            let { oldPassword, newPassword } = req.body;

            let user = await userController.GetUserById(userId);
            if (!user) {
                return res.status(404).send("user khong ton tai");
            }

            // check old password
            let isMatch = await userController.CompareLogin(user, oldPassword);
            if (!isMatch) {
                return res.status(400).send("mat khau cu khong dung");
            }

            // update password (nhớ hash trong controller)
            await userController.UpdatePassword(userId, newPassword);

            // logout luôn để tránh dùng token cũ
            res.cookie("LOGIN_NNPTUD_S3", "", {
                maxAge: 0,
                httpOnly: true
            });

            res.send("doi mat khau thanh cong, vui long dang nhap lai");

        } catch (err) {
            res.status(500).send({ message: err.message });
        }
    }
);
module.exports = router;