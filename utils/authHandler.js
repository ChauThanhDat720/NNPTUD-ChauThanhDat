let jwt = require('jsonwebtoken')
let userController = require("../controllers/users");

module.exports = {
    checkLogin: function (req, res, next) {
        try {
            let token;
            // 1. Try cookie first
            if (req.cookies && req.cookies.token) {
                token = req.cookies.token;
            } else {
                // 2. Fall back to Authorization header
                let authorizationToken = req.headers.authorization;
                if (!authorizationToken || !authorizationToken.startsWith("Bearer ")) {
                    return res.status(401).send({ message: "Bạn chưa đăng nhập" });
                }
                token = authorizationToken.split(' ')[1];
            }

            // jwt.verify throws if expired or invalid, no need to manually check exp
            let result = jwt.verify(token, 'HUTECH');
            req.userId = result.id;
            next();
        } catch (error) {
            return res.status(401).send({ message: "Bạn chưa đăng nhập hoặc token đã hết hạn" });
        }
    },

    checkRole: function (...requiredRoles) {
        return async function (req, res, next) {
            try {
                let userId = req.userId;
                let getUser = await userController.FindByID(userId);
                if (!getUser) {
                    return res.status(403).send({ message: "Người dùng không tồn tại" });
                }
                let roleName = getUser.role.name;
                if (requiredRoles.includes(roleName)) {
                    next();
                } else {
                    res.status(403).send({ message: "Bạn không có quyền thực hiện hành động này" });
                }
            } catch (error) {
                res.status(403).send({ message: "Không thể xác thực quyền" });
            }
        }
    }
}