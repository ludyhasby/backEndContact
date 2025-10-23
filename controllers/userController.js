const asyncHandler = require("express-async-handler");
const bcrypt = require("bcrypt"); 
const User = require("../models/userModel"); 
const jwt = require("jsonwebtoken"); 

//@describe register a user
//@route POST /api/users/register
// @access public 

const registerUser = asyncHandler(async (req, res) => {
    const {username, email, password} = req.body; 
    if(!username || !email || !password){
        res.status(400); 
        throw new Error("All fields are mandatory!"); 
    }
    const userAvailabel = await User.findOne({email}); 
    if (userAvailabel){
        res.status(400); 
        throw new Error("User already registered!"); 
    }
    // Hashing password 
    const handshedPassword = await bcrypt.hash(password, 10); // solved rounds
    console.log("Hashed Password: ", handshedPassword); 
    const user = await User.create({
        username, 
        email, 
        password: handshedPassword,
    }); 
    console.log(`User created ${user}`)
    if (user){
        res.status(201).json({_id: user.id, email: user.email})
    }else{
        res.status(400); 
        throw new Error("user data is not valid"); 
    }
    res.json({message : "Register the user "}); 
});
const loginUser = asyncHandler(async (req, res) => {
    const {email, password} = req.body; 
    if(!email || !password){
        res.status(400); 
        throw new Error("All fields are mandatory"); 
    }
    const user = await User.findOne({email}); 
    // compare password with hash
    if(user&&(await bcrypt.compare(password, user.password))){
        const accessToken = jwt.sign({
            user : {
                username: user.username, 
                email: user.email, 
                id: user.id
            },
        }, 
        process.env.ACCESS_TOKEN_SECRET, 
        {expiresIn: "20m"}
    ); 
        res.status(200).json({accessToken}); 
    }else{
        res.status(401)
        throw new Error("Email or Password is not valid"); 
    }
});

//@describe Current User Info
//@route POST /api/users/current
// @access private 

const currentUser = asyncHandler(async (req, res) => {
    res.json(req.user); 
});

module.exports= {registerUser,loginUser,currentUser}; 