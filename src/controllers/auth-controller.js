const User = require("../models/auth-model");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken"); // Required for JWT generation

// Register User
const register = async (req, res) => {
  const { name, email, password } = req.body;

  let errors = [];

  // Validate the fields
  if (!name) errors.push({ field: "name", message: "Name is required." });
  if (!email) errors.push({ field: "email", message: "Email is required." });
  if (!password) errors.push({ field: "password", message: "Password is required." });

  // If there are validation errors, return them
  if (errors.length > 0) return res.status(400).json({ errors });

  try {
    // Check if email already exists
    const emailExists = await User.findUserByEmail(email);

    if (emailExists)
      return res.status(400).json({ message: "Email already registered" });

    // Hash the password before saving it to the database
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    // Create the user in the database
    await User.createUser(name, email, hashedPassword);

    res.status(201).json({ message: "User has been created." });
  } catch (error) {
    console.error("Error during registration:", error);
    res.status(500).json({ message: "Server error during registration." });
  }
};

// Login User
const login = async (req, res) => {
  const { email, password } = req.body;

  let errors = [];

  // Validate the fields
  if (!email) errors.push({ field: "email", message: "Email is required." });
  if (!password) errors.push({ field: "password", message: "Password is required." });

  // If there are validation errors, return them
  if (errors.length > 0) return res.status(400).json({ errors });

  try {
    // Check if user exists in the database
    const user = await User.findUserByEmail(email);

    // If no user found, return an error
    if (!user)
      return res.status(401).json({ message: "Invalid email or password." });

    // Compare the provided password with the stored hashed password
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch)
      return res.status(401).json({ message: "Invalid email or password." });

    // Create a JWT token
    const token = jwt.sign(
      { id: user.id, email: user.email },  // Payload
      process.env.JWT_SECRET,              // Secret key from .env file
      { expiresIn: "1h" }                 // Token expiration time (1 hour)
    );

    // Send the token to the client
    res.status(200).json({ message: "Login successful", token });

  } catch (error) {
    console.error("Error during login:", error);
    res.status(500).json({ message: "Server error during login." });
  }
};

module.exports = {
  register,
  login,
};