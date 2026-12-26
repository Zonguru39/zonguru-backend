const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const mongoose = require("mongoose");
const crypto = require("crypto");

const app = express();

app.use(cors({
  origin: true,
  methods: ["GET","POST","PUT","PATCH","DELETE","OPTIONS"],
  allowedHeaders: ["Content-Type","Authorization","Cache-Control","Pragma"]
}));
app.options("*", cors());
app.use(express.json({limit:"16mb"}));
app.use(express.urlencoded({extended:false}));

// Sweet-only diagnostics for authentication/profile connectivity. Never log
// credentials, bearer tokens, request bodies, or personal account data.
app.use((req,res,next)=>{
  if(req.path==="/api/me"||req.path==="/api/auth/login"||(req.method==="OPTIONS"&&req.path==="/api/me")){
    const started=Date.now();
    console.log("[sweet-connectivity] request",{
      method:req.method,path:req.path,origin:req.headers.origin||"none",
      hasAuthorization:!!req.headers.authorization,
      requestedHeaders:req.headers["access-control-request-headers"]||"none"
    });
    res.on("finish",()=>console.log("[sweet-connectivity] response",{
      method:req.method,path:req.path,status:res.statusCode,elapsedMs:Date.now()-started,
      allowOrigin:res.getHeader("access-control-allow-origin")||"none",
      allowHeaders:res.getHeader("access-control-allow-headers")||"none"
    }));
  }
  next();
});

const PORT = process.env.PORT || 3000;
const MONGO_URL = process.env.MONGO_URL;
const JWT_SECRET = process.env.JWT_SECRET || "change-me";

function hashPassword(p){
  const salt=crypto.randomBytes(16).toString("hex");
  const hash=crypto.scryptSync(p,salt,64).toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(p,stored){
  try{
    const [salt,hash]=String(stored).split(":");
    const test=crypto.scryptSync(p,salt,64).toString("hex");
    return crypto.timingSafeEqual(Buffer.from(test,"hex"),Buffer.from(hash,"hex"));
  }catch{return false;}
}
// Login uses asynchronous scrypt so password verification does not block
// the single Node.js event loop on the small VIP Channel instance.
function verifyPasswordAsync(p,stored){
  return new Promise(resolve=>{
    try{
      const [salt,hash]=String(stored||"").split(":");
      if(!salt||!hash)return resolve(false);
      crypto.scrypt(p,salt,64,{maxmem:64*1024*1024},(error,key)=>{
        if(error)return resolve(false);
        const expected=Buffer.from(hash,"hex");
        if(expected.length!==key.length)return resolve(false);
        resolve(crypto.timingSafeEqual(key,expected));
      });
    }catch{return resolve(false);}
  });
}
function emailOf(v){return String(v||"").trim().toLowerCase();}
function signUser(user){
  return jwt.sign({id:user._id.toString(),username:user.username,role:user.role},JWT_SECRET,{expiresIn:"30d"});
}
function publicUser(user){
  const w=walletMap(user),cur=normCurrency(user.currency);
  const primaryUSDT=Number(w.USDT||0);
  return {
    id:user._id, username:user.username, email:user.email, phone:user.phone,
    emailVerified:true, role:user.role, balance:Number(convertCurrencyAmount(primaryUSDT,"USDT",cur).toFixed(2)),
    currency:cur, balances:{USDT:primaryUSDT}, totalProfit:user.totalProfit,
    referralCode:user.referralCode, referredBy:user.referredBy||null,
    frozenAmount:Number(user.frozenAmount||0),
    creditPoints:Number(user.creditPoints||0),
    referralBonus:Number(user.referralBonus||0),
    creditScore:Number(user.creditScore??100),
    vipLevel:Number(user.vipLevel||0),
    spinTickets:Number(user.spinTickets||0),
    avatarUrl:user.avatarUrl||""
  };
}

const UserSchema=new mongoose.Schema({
  username:{type:String,required:true,unique:true,trim:true},
  email:{type:String,required:true,unique:true,lowercase:true,trim:true},
  phone:{type:String,required:true,trim:true},
  dateOfBirth:{type:Date,default:null},
  emailVerified:{type:Boolean,default:true},
  passwordHash:{type:String,required:true},
  withdrawalPasswordHash:{type:String,default:""},
  bankAccounts:[{bankName:{type:String,required:true},accountName:{type:String,required:true},accountNumber:{type:String,required:true},additionalDetails:{type:String,default:""},createdAt:{type:Date,default:Date.now}}],
  role:{type:String,default:"user"},
  balance:{type:Number,default:0},
  currency:{type:String,default:"USDT"},
  balances:{type:mongoose.Schema.Types.Mixed,default:{}},
  totalProfit:{type:Number,default:0},
  referralCode:{type:String,unique:true},
  referredBy:{type:String,default:null},
  frozenAmount:{type:Number,default:0},
  creditPoints:{type:Number,default:0},
  referralBonus:{type:Number,default:0},
  creditScore:{type:Number,default:100},
  vipLevel:{type:Number,default:0,min:0,max:3},
  insufficientBalanceEnabled:{type:Boolean,default:false},
  insufficientBalanceTaskNumber:{type:Number,default:0,min:0,max:5},
  insufficientBalanceRequiredAmount:{type:Number,default:0,min:0},
  insufficientBalanceRemainingAmount:{type:Number,min:0},
  insufficientBalanceCommissionMultiplier:{type:Number,default:1,min:1,max:20},
  spinTickets:{type:Number,default:0,min:0},
  spinHistory:[{spinId:{type:String,required:true},prizeId:{type:String,required:true},label:{type:String,required:true},amount:{type:Number,default:0},creditedUSDT:{type:Number,default:0},claimStatus:{type:String,enum:["unclaimed","claimed"],default:"unclaimed"},createdAt:{type:Date,default:Date.now},claimedAt:{type:Date,default:null}}],
  luckySpinMode:{type:String,enum:["random","no_reward","usd10","usd50","usd1000","iphone18promax","five_tickets"],default:"random"},
  avatarUrl:{type:String,default:"",trim:true},
  lastSeenAt:{type:Date,default:null,index:true},
  ownerAdminId:{type:String,default:null,index:true},
  ownerAdminUsername:{type:String,default:""},
  inviteCodeUsed:{type:String,default:""},
  vipChannelOwnerAdminId:{type:String,default:null,index:true},
  vipChannelOwnerAdminUsername:{type:String,default:""},
  vipChannelInviteCodeUsed:{type:String,default:""},
  registrationDeviceHash:{type:String},
  registrationIpHash:{type:String},
  vipChannelJoinedAt:{type:Date,default:null,index:true},
  vipChannelSuspended:{type:Boolean,default:false,index:true},
  vipChannelSuspendedAt:{type:Date,default:null},
   vipChannelProfitRate:{type:Number,default:null,min:0,max:100},
  recentTaskProductIds:[mongoose.Schema.Types.ObjectId],
  createdAt:{type:Date,default:Date.now}
});
UserSchema.index({registrationDeviceHash:1},{partialFilterExpression:{registrationDeviceHash:{$type:"string"}},name:"sweet_registration_device_lookup"});
const InviteCodeSchema=new mongoose.Schema({
  code:{type:String,unique:true,index:true},
  ownerAdminId:{type:String,default:null},
  ownerAdminUsername:{type:String,default:""},
  active:{type:Boolean,default:true},
  usedBy:{type:mongoose.Schema.Types.ObjectId,default:null},
  usedAt:{type:Date,default:null},
  useCount:{type:Number,default:0,min:0},
  lastUsedAt:{type:Date,default:null},
  createdAt:{type:Date,default:Date.now}
},{collection:"invite_codes",strict:false});
const InviteCode=mongoose.model("InviteCode",InviteCodeSchema);

// VIP Channel referrals are intentionally stored separately from legacy
// Zonguru/Second Admin invite codes. This keeps ownership domains isolated.
const VipChannelInviteCodeSchema=new mongoose.Schema({
  code:{type:String,required:true,unique:true,index:true,trim:true,uppercase:true},
  ownerVipAdminId:{type:String,required:true,index:true},
  ownerVipAdminUsername:{type:String,default:""},
  active:{type:Boolean,default:true,index:true},
  useCount:{type:Number,default:0,min:0},
  createdAt:{type:Date,default:Date.now},
  revokedAt:{type:Date,default:null}
},{collection:"vip_channel_invite_codes",strict:false});
const VipChannelInviteCode=mongoose.model("VipChannelInviteCode",VipChannelInviteCodeSchema);

const SweetRegistrationRequestSchema=new mongoose.Schema({
  username:{type:String,required:true,trim:true},
  email:{type:String,required:true,lowercase:true,trim:true},
  phone:{type:String,required:true,trim:true},
  dateOfBirth:{type:Date,default:null},
  passwordHash:{type:String,required:true,select:false},
  inviteCode:{type:String,required:true,uppercase:true,trim:true},
  registrationDeviceHash:{type:String,required:true,index:true},
  registrationIpHash:{type:String,default:""},
  vipChannelOwnerAdminId:{type:String,required:true,index:true},
  vipChannelOwnerAdminUsername:{type:String,default:""},
  status:{type:String,enum:["pending","approved","rejected"],default:"pending",index:true},
  requestedAt:{type:Date,default:Date.now,index:true},
  expiresAt:{type:Date,default:()=>new Date(Date.now()+24*60*60*1000)},
  reviewedAt:{type:Date,default:null},
  reviewedBy:{type:String,default:""},
  reviewNote:{type:String,default:""}
},{collection:"sweet_registration_requests",strict:false});
SweetRegistrationRequestSchema.index({registrationDeviceHash:1},{unique:true,partialFilterExpression:{status:"pending"},name:"sweet_pending_device_unique"});
SweetRegistrationRequestSchema.index({username:1},{unique:true,partialFilterExpression:{status:"pending"},name:"sweet_pending_username_unique"});
SweetRegistrationRequestSchema.index({email:1},{unique:true,partialFilterExpression:{status:"pending"},name:"sweet_pending_email_unique"});
const SweetRegistrationRequest=mongoose.model("SweetRegistrationRequest",SweetRegistrationRequestSchema);


// Shared VIP Channel admin records are managed by the separate admin service.
// The platform backend reads only activation policy fields from this collection.
const VipChannelAdminSchema=new mongoose.Schema({
  username:{type:String,required:true,unique:true,index:true,trim:true},
  passwordHash:{type:String,required:true,select:false},
  active:{type:Boolean,default:true,index:true},
  profitRate:{type:Number,default:3,enum:[3,6,9,12,25]},
  minActivationUSDT:{type:Number,default:1,min:0.01},
  maxActivationUSDT:{type:Number,default:100000,min:0.01},
  supportTelegramUrl:{type:String,default:""},
  createdAt:{type:Date,default:Date.now},
  updatedAt:{type:Date,default:Date.now}
},{collection:"vip_channel_admins",strict:false});
const VipChannelAdmin=mongoose.model("VipChannelAdmin",VipChannelAdminSchema);

const ProductSchema=new mongoose.Schema({
  name:String,description:String,category:String,
  price:{type:Number,default:0},profitRate:{type:Number,default:0},
  image:String,
  balanceGuardEnabled:{type:Boolean,default:false},
  specialTask:{type:Boolean,default:false},
  specialTaskNumber:{type:Number,default:0,min:0,max:5},
  specialRequiredAmount:{type:Number,default:0,min:0},
  specialCommissionMultiplier:{type:Number,default:1,min:1,max:20},
  requiredVip:{type:Number,default:0,min:0,max:3},
  minBalance:{type:Number,default:0},
  maxBalance:{type:Number,default:0},
  minAmount:Number,maxAmount:Number,
  dailyRate:Number,durationDays:Number,
  active:{type:Boolean,default:true},
  valueTier:{type:Number,default:3,min:1,max:5}
});
function generateNumericRecordId(){return String(100000000000000n+(BigInt('0x'+crypto.randomBytes(7).toString('hex'))%900000000000000n));}
const TransactionSchema=new mongoose.Schema({
  transactionId:{type:String,default:generateNumericRecordId,index:true},
  userId:mongoose.Schema.Types.ObjectId,type:String,amount:Number,
  currency:{type:String,default:"USDT"},
  convertedAmountUSDT:{type:Number,default:null},
  method:String,details:Object,proofImage:{type:String,default:""},status:{type:String,default:"pending"},
  note:String,rejectionReason:{type:String,default:""},
  reserved:{type:Boolean,default:false},
  debitedCurrency:{type:String,default:""},debitedAmount:{type:Number,default:0},
  createdAt:{type:Date,default:Date.now},reviewedAt:Date
});
const BonusSchema=new mongoose.Schema({
 userId:{type:mongoose.Schema.Types.ObjectId,required:true,index:true},
 createdBy:{type:String,default:"admin"},
 title:{type:String,default:"Bonus"},
 message:{type:String,default:""},
 amountUSD:{type:Number,default:null,min:0.01},
 currency:{type:String,enum:['USD'],default:'USD'},
 amountUSDT:{type:Number,default:null,min:0.01},
 expiresAt:{type:Date,required:true,index:true},
 status:{type:String,enum:["active","claimed","expired"],default:"active",index:true},
 claimedAt:{type:Date,default:null},
 createdAt:{type:Date,default:Date.now}
},{collection:"user_bonuses"});
const Bonus=mongoose.model("Bonus",BonusSchema);
const NotificationSchema=new mongoose.Schema({
  userId:{type:mongoose.Schema.Types.ObjectId,required:true,index:true},
  type:{type:String,default:"system",index:true},
  title:{type:String,default:""},
  text:{type:String,default:""},
  metadata:{type:mongoose.Schema.Types.Mixed,default:{}},
  read:{type:Boolean,default:false,index:true},
  createdAt:{type:Date,default:Date.now,index:true}
},{collection:"notifications"});
const Notification=mongoose.model("Notification",NotificationSchema);
const AdminActivitySchema=new mongoose.Schema({
  eventType:{type:String,enum:["register","login"],required:true,index:true},
  userId:{type:mongoose.Schema.Types.ObjectId,default:null,index:true},
  username:{type:String,default:""},email:{type:String,default:""},phone:{type:String,default:""},
  ip:{type:String,default:"unknown"},device:{type:String,default:"Unknown device"},
  ownerAdminId:{type:String,default:null,index:true},createdAt:{type:Date,default:Date.now,index:true}
},{collection:"admin_activity"});
const AdminActivity=mongoose.model("AdminActivity",AdminActivitySchema);
function requestDeviceDetails(req){
  const forwarded=String(req.headers["x-forwarded-for"]||"").split(",")[0].trim();
  const rawIp=forwarded||String(req.ip||req.socket?.remoteAddress||"unknown");
  return {ip:rawIp.replace(/^::ffff:/,"").slice(0,64),device:String(req.headers["user-agent"]||"Unknown device").slice(0,300)};
}
async function recordAdminActivity(eventType,user,req){
  try{
    const details=requestDeviceDetails(req);
    await AdminActivity.create({eventType,userId:user?._id||null,username:String(user?.username||"").slice(0,80),
      email:String(user?.email||"").slice(0,160),phone:String(user?.phone||"").slice(0,40),
      ip:details.ip,device:details.device,ownerAdminId:user?.ownerAdminId||null,createdAt:new Date()});
  }catch(e){console.error("admin activity record failed",eventType,e.message);}
}
const MessageSchema=new mongoose.Schema({
  userId:mongoose.Schema.Types.ObjectId,subject:String,text:String,
  image:{type:String,default:""},
  quickSupport:{type:Boolean,default:false},
  sender:{type:String,default:"system"},
  senderName:{type:String,default:""},
  read:{type:Boolean,default:false},
  readByAdmins:{type:[String],default:[]},
  readAt:{type:Date,default:null},createdAt:{type:Date,default:Date.now}
});

const User=mongoose.model("User",UserSchema);
const Product=mongoose.model("Product",ProductSchema);
const Transaction=mongoose.model("Transaction",TransactionSchema);
const ActivationSchema=new mongoose.Schema({
 activationId:{type:String,default:generateNumericRecordId,index:true},
 userId:{type:mongoose.Schema.Types.ObjectId,required:true,index:true},
 orderNumber:{type:String,required:true,index:true},
 title:{type:String,default:"VIP Channel Activation"},
 choice:{type:String,default:"Pure"},
 amountUSDT:{type:Number,required:true,min:0.01},
 displayAmount:{type:Number,required:true,min:0.01},
 currency:{type:String,default:"USDT"},
 profitRate:{type:Number,required:true},
 profitUSDT:{type:Number,required:true},
 status:{type:String,enum:["active","completed","failed_pending","success_pending","failed"],default:"active",index:true},
 failedRequestedAt:{type:Date,default:null},
 failedBy:{type:String,default:""},
 startedAt:{type:Date,default:Date.now},
 completesAt:{type:Date,required:true,index:true},
 completedAt:{type:Date,default:null}
},{collection:"vip_channel_activations"});
const Activation=mongoose.model("Activation",ActivationSchema);

const Message=mongoose.model("Message",MessageSchema);

const VipGuestSupportSessionSchema=new mongoose.Schema({
  publicId:{type:String,required:true,unique:true,index:true},
  guestKeyHash:{type:String,required:true,unique:true,index:true},
  active:{type:Boolean,default:true,index:true},
  lastSeenAt:{type:Date,default:Date.now},
  createdAt:{type:Date,default:Date.now}
},{collection:"vip_channel_guest_support_sessions",strict:false});
const VipGuestSupportMessageSchema=new mongoose.Schema({
  guestId:{type:mongoose.Schema.Types.ObjectId,required:true,index:true},
  sender:{type:String,enum:["guest","admin"],required:true},
  senderName:{type:String,default:""},
  text:{type:String,required:true,maxlength:2000},
  read:{type:Boolean,default:false},
  createdAt:{type:Date,default:Date.now}
},{collection:"vip_channel_guest_support_messages",strict:false});
const VipGuestSupportSession=mongoose.model("VipGuestSupportSession",VipGuestSupportSessionSchema);
const VipGuestSupportMessage=mongoose.model("VipGuestSupportMessage",VipGuestSupportMessageSchema);

const AnnouncementSchema=new mongoose.Schema({
  title:{type:String,default:""},
  text:{type:String,default:""},
  image:{type:String,default:""},
  audience:{type:String,enum:["all","selected"],default:"all",index:true},
  recipientIds:[{type:mongoose.Schema.Types.ObjectId,ref:"User"}],
  dismissedBy:[{type:mongoose.Schema.Types.ObjectId,ref:"User"}],
  active:{type:Boolean,default:true,index:true},
  createdBy:{type:String,default:"admin"},
  createdAt:{type:Date,default:Date.now}
});
const Announcement=mongoose.model("Announcement",AnnouncementSchema);
const LiveActivityItemSchema=new mongoose.Schema({phone:{type:String,required:true,trim:true,maxlength:40},message:{type:String,required:true,trim:true,maxlength:180},amountText:{type:String,required:true,trim:true,maxlength:50},active:{type:Boolean,default:true,index:true},createdAt:{type:Date,default:Date.now}},{collection:"live_activity_items"});
const LiveActivityItem=mongoose.model("LiveActivityItem",LiveActivityItemSchema);
const LiveActivitySettingsSchema=new mongoose.Schema({key:{type:String,default:"global",unique:true},enabled:{type:Boolean,default:true},speedSeconds:{type:Number,default:120,min:30,max:300},updatedAt:{type:Date,default:Date.now}},{collection:"live_activity_settings"});
const LiveActivitySettings=mongoose.model("LiveActivitySettings",LiveActivitySettingsSchema);

const TaskProgressSchema=new mongoose.Schema({
  userId:{type:mongoose.Schema.Types.ObjectId,unique:true},
  productIds:[mongoose.Schema.Types.ObjectId],
  completedIds:[mongoose.Schema.Types.ObjectId],
  recentProductIds:[mongoose.Schema.Types.ObjectId],
  currentProductId:{type:mongoose.Schema.Types.ObjectId,default:null},
  currentProductAmount:{type:Number,default:0},
  currentTaskNumber:{type:Number,default:0,min:0,max:5},
  startedAt:{type:Date,default:Date.now},
  updatedAt:{type:Date,default:Date.now}
});
const TaskProgress=mongoose.model("TaskProgress",TaskProgressSchema);
const OrderSchema=new mongoose.Schema({
  userId:mongoose.Schema.Types.ObjectId,
  productId:mongoose.Schema.Types.ObjectId,
  productName:String,amount:Number,profitRate:Number,commission:Number,
  commissionUSDT:{type:Number,default:null},currency:{type:String,default:"USDT"},
  baseCommission:{type:Number,default:0},
  commissionMultiplier:{type:Number,default:1},
  availableBalance:{type:Number,default:0},
  shortfall:{type:Number,default:0},
  taskNumber:{type:Number,default:0},
  reviewText:{type:String,default:""},
  status:{type:String,default:"completed"},
  createdAt:{type:Date,default:Date.now}
});
// Supports the user-scoped completed-order time window used by profit summaries.
OrderSchema.index({userId:1,status:1,createdAt:-1});
const Order=mongoose.model("Order",OrderSchema);
const PlatformSettingSchema=new mongoose.Schema({
  key:{type:String,unique:true,index:true},
  value:{type:mongoose.Schema.Types.Mixed,default:null},
  updatedAt:{type:Date,default:Date.now}
},{collection:"platform_settings"});
const PlatformSetting=mongoose.model("PlatformSetting",PlatformSettingSchema);

const VipChannelControlAuditSchema=new mongoose.Schema({
  actor:{type:String,default:"main-admin",maxlength:100},
  changes:{type:mongoose.Schema.Types.Mixed,default:{}},
  ip:{type:String,default:"unknown",maxlength:64},
  createdAt:{type:Date,default:Date.now,index:true}
},{collection:"vip_channel_control_audit",strict:true});
const VipChannelControlAudit=mongoose.model("VipChannelControlAudit",VipChannelControlAuditSchema);
const VIP_CHANNEL_CONTROL_DEFAULTS=Object.freeze({maintenanceEnabled:false,registrationEnabled:true,loginEnabled:true});
app.get("/api/public/customer-service-profile",async(req,res)=>{try{const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();const value=row&&row.value&&typeof row.value==="object"?row.value:{};res.set("Cache-Control","no-store");return res.json({success:true,name:"Sweet Customer Service",photo:value.customerServicePhoto||""})}catch(error){console.error("Customer service profile read:",error.message);return res.status(500).json({success:false,message:"Unable to load customer service profile"})}});
async function getVipChannelControlSettings(){
  const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
  const value=row&&row.value&&typeof row.value==="object"?row.value:{};
  return {
    maintenanceEnabled:value.maintenanceEnabled===true,
    registrationEnabled:value.registrationEnabled!==false,
    loginEnabled:value.loginEnabled!==false,
    autoReplyEnabled:value.autoReplyEnabled!==false,
    customerServicePhoto:value.customerServicePhoto||"",
    updatedAt:row?.updatedAt||null
  };
}


const VipChannelMediaSchema=new mongoose.Schema({
  type:{type:String,enum:["banner","entry","gallery","hot","video"],required:true,index:true},
  title:{type:String,default:"",maxlength:120},
  caption:{type:String,default:"",maxlength:240},
  image:{type:String,default:""},
  videoUrl:{type:String,default:""},
  hotProfileSlot:{type:Number,default:0,min:0,max:20,index:true},
  hotPhotoOrder:{type:Number,default:0,min:0,max:99},
  sortOrder:{type:Number,default:0,min:0,max:9999},
  active:{type:Boolean,default:true,index:true},
  ownerVipAdminId:{type:String,default:null,index:true},
  ownerVipAdminUsername:{type:String,default:""},
  legacyAdminMediaId:{type:String,default:"",index:true},
  createdAt:{type:Date,default:Date.now},
  updatedAt:{type:Date,default:Date.now}
},{collection:"vip_channel_media"});
const VipChannelMedia=mongoose.model("VipChannelMedia",VipChannelMediaSchema);
function cleanVipChannelMedia(item){
  return {id:String(item._id),type:item.type,title:item.title||"",caption:item.caption||"",image:item.image||"",videoUrl:item.videoUrl||"",hotProfileSlot:Number(item.hotProfileSlot||0),hotPhotoOrder:Number(item.hotPhotoOrder||0),sortOrder:Number(item.sortOrder||0),active:item.active!==false,createdAt:item.createdAt||null,updatedAt:item.updatedAt||null};
}
function cleanVipChannelMediaMetadata(item){
  const media=cleanVipChannelMedia(item);
  delete media.image; // Send image bytes only through dedicated lazy image endpoints.
  delete media.photos;
  return media;
}
function sortVipChannelMedia(items){
  // Sort in Node rather than MongoDB: base64 image fields can exceed MongoDB's
  // in-memory sort threshold even though the result set itself is valid.
  return items.sort((a,b)=>String(a.type||"").localeCompare(String(b.type||""))||Number(a.sortOrder||0)-Number(b.sortOrder||0)||(new Date(b.createdAt||0).getTime()-new Date(a.createdAt||0).getTime()));
}



app.disable("x-powered-by");

app.get("/health",async(req,res)=>{
  try{
    if(mongoose.connection.readyState!==1)
      return res.status(503).json({success:false,service:"Zonguru Backend",status:"unhealthy",database:"disconnected"});
    await mongoose.connection.db.admin().ping();
    res.status(200).json({
      success:true,
      service:"Zonguru Backend",
      status:"online",
      database:"connected",
      timestamp:new Date().toISOString()
    });
  }catch(e){
    console.error("health check",e.message);
    res.status(503).json({success:false,service:"Zonguru Backend",status:"unhealthy",database:"error"});
  }
});

app.get("/",(req,res)=>res.json({success:true,service:"Zonguru Backend",status:"online",version:"live-chat-v1"}));

app.get("/api/public/events",async(req,res)=>{try{const setting=await PlatformSetting.findOne({key:"events_content"}).lean();res.set("Cache-Control","no-store");const v=setting?.value||{};res.json({success:true,event:{title:String(v.title||"Salary List"),text:String(v.text||""),image:String(v.image||""),updatedAt:setting?.updatedAt||null}})}catch(e){res.status(500).json({success:false,message:"Failed to load Events content"})}});
app.put("/api/internal/events",async(req,res)=>{try{const key=String(req.headers["x-deposit-settings-key"]||"");if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY)return res.status(401).json({success:false,message:"Unauthorized"});const title=String(req.body?.title||"").trim(),text=String(req.body?.text||"").trim(),image=String(req.body?.image||"").trim();if(title.length>120||text.length>8000)return res.status(400).json({success:false,message:"Title or event text is too long"});if(image&&(!/^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(image)||image.length>14000000))return res.status(400).json({success:false,message:"Image must be PNG, JPG, WEBP or GIF and no larger than 10 MB"});const setting=await PlatformSetting.findOneAndUpdate({key:"events_content"},{$set:{value:{title,text,image},updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});res.json({success:true,event:setting.value,message:"Events content saved"})}catch(e){console.error("Save Events content:",e.message);res.status(500).json({success:false,message:"Failed to save Events content"})}});

app.get("/api/public/deposit-addresses",async(req,res)=>{
  try{
    const setting=await PlatformSetting.findOne({key:"deposit_addresses"}).lean();
    const defaults={
      "USDT-TRC20":"TS3fFhpyCECAtEnV7gurRyojgKVznieun5",
      "USDT-ERC20":"0x84a872810ab213eacb8ac8e9e962faf34cd9a72b",
      "ETH-ERC20":"0x84a872810ab213eacb8ac8e9e962faf34cd9a72b",
      "BTC-BTC":"176xzWWVLW5KsHoikVPatuinJJ6vMrvifW"
    };
    res.json({success:true,addresses:{...defaults,...(setting?.value||{})}});
  }catch(e){res.status(500).json({success:false,message:"Failed to load deposit addresses"});}
});

app.put("/api/internal/deposit-addresses",async(req,res)=>{
  try{
    const key=String(req.headers["x-deposit-settings-key"]||"");
    if(!process.env.DEPOSIT_SETTINGS_KEY || key!==process.env.DEPOSIT_SETTINGS_KEY)
      return res.status(401).json({success:false,message:"Unauthorized"});
    const body=req.body||{};
    const addresses={
      "USDT-TRC20":String(body["USDT-TRC20"]||"").trim(),
      "USDT-ERC20":String(body["USDT-ERC20"]||"").trim(),
      "ETH-ERC20":String(body["ETH-ERC20"]||"").trim(),
      "BTC-BTC":String(body["BTC-BTC"]||"").trim()
    };
    if(Object.values(addresses).some(v=>!v)) return res.status(400).json({success:false,message:"All deposit addresses are required."});
    const setting=await PlatformSetting.findOneAndUpdate(
      {key:"deposit_addresses"},
      {$set:{value:addresses,updatedAt:new Date()}},
      {upsert:true,new:true,setDefaultsOnInsert:true}
    );
    res.json({success:true,addresses:setting.value});
  }catch(e){
    console.error("Deposit address update:",e.message);
    res.status(500).json({success:false,message:"Failed to save deposit addresses"});
  }
});


const VIP_DEPOSIT_ADDRESS_DEFAULTS={"USDT-TRC20":"","USDT-ERC20":"","ETH-ERC20":"","BTC-BTC":""};
app.get("/api/public/vip-channel/deposit-addresses",async(req,res)=>{
  try{
    const setting=await PlatformSetting.findOne({key:"vip_channel_deposit_addresses"}).lean();
    res.set("Cache-Control","no-store");
    res.json({success:true,addresses:{...VIP_DEPOSIT_ADDRESS_DEFAULTS,...(setting?.value||{})}});
  }catch(e){res.status(500).json({success:false,message:"Failed to load VIP Channel deposit addresses"});}
});
app.put("/api/internal/vip-channel/deposit-addresses",async(req,res)=>{
  try{
    const key=String(req.headers["x-deposit-settings-key"]||"");
    if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY)
      return res.status(401).json({success:false,message:"Unauthorized"});
    const body=req.body||{},addresses={};
    for(const k of Object.keys(VIP_DEPOSIT_ADDRESS_DEFAULTS)){
      addresses[k]=String(body[k]??"").trim();
      if(!addresses[k])return res.status(400).json({success:false,message:"All VIP Channel deposit addresses are required."});
      if(addresses[k].length>180)return res.status(400).json({success:false,message:"Deposit address is too long."});
    }
    const setting=await PlatformSetting.findOneAndUpdate({key:"vip_channel_deposit_addresses"},{$set:{value:addresses,updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});
    res.set("Cache-Control","no-store");res.json({success:true,addresses:setting.value});
  }catch(e){console.error("VIP deposit address update:",e.message);res.status(500).json({success:false,message:"Failed to save VIP Channel deposit addresses"});}
});

// Shared Sweet VIP Channel media bridge. The admin API calls these routes with
// the existing server-to-server bridge secret so both admin and users use this
// backend's single vip_channel_media collection.
function authorizeVipChannelMediaBridge(req,res){
  const key=String(req.headers["x-deposit-settings-key"]||"");
  if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY){
    res.status(401).json({success:false,message:"Unauthorized"});
    return false;
  }
  return true;
}
function normalizeVipChannelVideoUrl(value){
  let videoUrl=String(value||"").trim();
  const iframeSrc=videoUrl.match(/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/i);
  if(iframeSrc)videoUrl=iframeSrc[1].trim();
  if(!videoUrl)return "";
  let parsed;
  try{parsed=new URL(videoUrl)}catch{return null}
  if(parsed.protocol!=="https:"||!parsed.hostname||parsed.username||parsed.password||parsed.href.length>2048)return null;
  return parsed.href;
}
// Sweet VIP media list route uses metadata-first reads to avoid loading all Base64 images into memory.
app.get("/api/internal/vip-channel/media",async(req,res)=>{
  if(!authorizeVipChannelMediaBridge(req,res))return;
  let responseStarted=false;
  try{
    // Do not load every Base64 image into memory at once. First fetch only
    // lightweight metadata, sort it, then stream one image document at a time.
    const cursor=VipChannelMedia.find({})
      .select("_id type title caption videoUrl hotProfileSlot hotPhotoOrder sortOrder active createdAt updatedAt")
      .lean()
      .cursor({batchSize:100});
    const metadata=[];
    try{for await(const item of cursor)metadata.push(item);}
    finally{await cursor.close().catch(()=>{});}
    const items=sortVipChannelMedia(metadata);
    res.status(200);
    res.set("Cache-Control","no-store");
    res.set("Content-Type","application/json; charset=utf-8");
    res.write('{"success":true,"items":[');
    responseStarted=true;
    for(let i=0;i<items.length;i++){
      const meta=items[i];
      const imageDoc=await VipChannelMedia.findById(meta._id).select("image").lean();
      const item=cleanVipChannelMedia({...meta,image:imageDoc?.image||""});
      if(i)res.write(",");
      res.write(JSON.stringify(item));
    }
    res.end("]}");
  }catch(e){
    console.error("Internal VIP Channel media list:",e.stack||e.message);
    if(!responseStarted)return res.status(500).json({success:false,message:"Unable to load Sweet VIP Channel content"});
    // Keep the streamed response syntactically valid if a later image read fails.
    res.end("]}");
  }
});
app.post("/api/internal/vip-channel/media",async(req,res)=>{
  if(!authorizeVipChannelMediaBridge(req,res))return;
  try{
    const type=String(req.body?.type||"");
    const title=String(req.body?.title||"").trim();
    const caption=String(req.body?.caption||"").trim();
    const hotProfileSlot=Number(req.body?.hotProfileSlot||0),hotPhotoOrder=Number(req.body?.hotPhotoOrder||0);
    const image=String(req.body?.image||"").trim();
    const sortOrder=Number(req.body?.sortOrder||0);
    const videoUrl=type==="video"?normalizeVipChannelVideoUrl(req.body?.videoUrl):"";
    if(!["banner","entry","gallery","hot","video"].includes(type))return res.status(400).json({success:false,message:"Choose a valid content type"});
    // Hot profile photos intentionally allow an empty title and never require a caption.
    // Sweet Hot upload deployment verification marker: keep this path independent of legacy media validation.
    if(type==="hot"){if(!Number.isInteger(hotProfileSlot)||hotProfileSlot<1||hotProfileSlot>20||!Number.isInteger(hotPhotoOrder)||hotPhotoOrder<0||hotPhotoOrder>99)return res.status(400).json({success:false,message:"Choose a Hot profile slot from 1 to 20 and a valid photo order"});if(title.length>120)return res.status(400).json({success:false,message:"Profile title must be 120 characters or fewer"});}else if(!title||title.length>120||caption.length>240)return res.status(400).json({success:false,message:"Enter a title and keep the caption within 240 characters"});
    if(type==="video"&&videoUrl===null)return res.status(400).json({success:false,message:"Enter a public HTTPS video URL or iframe embed code"});
    if(!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(image)||image.length>12*1024*1024)return res.status(400).json({success:false,message:"Upload a valid cover image no larger than 9 MB"});
    if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:"Sort order must be from 0 to 9999"});
    const mediaData={type,title,caption:type==="hot"?"":caption,image,videoUrl:type==="video"?videoUrl:"",hotProfileSlot:type==="hot"?hotProfileSlot:0,hotPhotoOrder:type==="hot"?hotPhotoOrder:0,sortOrder,active:req.body?.active!==false,ownerVipAdminId:null,ownerVipAdminUsername:"Main Admin",updatedAt:new Date()};
    const legacyAdminMediaId=String(req.body?.legacyAdminMediaId||"").trim().slice(0,100);
    let item;
    if(legacyAdminMediaId){
      let existing=await VipChannelMedia.findOne({legacyAdminMediaId}).lean();
      if(!existing)existing=await VipChannelMedia.findOne({legacyAdminMediaId:{$in:[null,""]},type,title,image,ownerVipAdminId:null}).lean();
      item=existing
        ? await VipChannelMedia.findByIdAndUpdate(existing._id,{$set:{...mediaData,legacyAdminMediaId}},{new:true,runValidators:true})
        : await VipChannelMedia.create({...mediaData,legacyAdminMediaId});
    }else{
      item=await VipChannelMedia.create(mediaData);
    }
    res.status(201).json({success:true,item:cleanVipChannelMedia(item.toObject())});
  }catch(e){console.error("Internal VIP Channel media create:",e.message);res.status(500).json({success:false,message:"Unable to save Sweet VIP Channel content"});}
});
app.put("/api/internal/vip-channel/media/:id",async(req,res)=>{
  if(!authorizeVipChannelMediaBridge(req,res))return;
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid content id"});
    const existing=await VipChannelMedia.findById(req.params.id).lean();
    if(!existing)return res.status(404).json({success:false,message:"VIP Channel content not found"});
    const update={};
    if(req.body?.type!==undefined){const type=String(req.body.type);if(!["banner","entry","gallery","hot","video"].includes(type))return res.status(400).json({success:false,message:"Choose a valid content type"});update.type=type;}
    if(req.body?.title!==undefined){update.title=String(req.body.title||"").trim();if(!update.title||update.title.length>120)return res.status(400).json({success:false,message:"Enter a title up to 120 characters"});}
    if(req.body?.caption!==undefined){update.caption=String(req.body.caption||"").trim();if(update.caption.length>240)return res.status(400).json({success:false,message:"Caption must be within 240 characters"});}
    if(req.body?.hotProfileSlot!==undefined){const n=Number(req.body.hotProfileSlot);if(!Number.isInteger(n)||n<1||n>20)return res.status(400).json({success:false,message:"Hot profile slot must be from 1 to 20"});update.hotProfileSlot=n;}
    if(req.body?.hotPhotoOrder!==undefined){const n=Number(req.body.hotPhotoOrder);if(!Number.isInteger(n)||n<0||n>99)return res.status(400).json({success:false,message:"Invalid Hot profile photo order"});update.hotPhotoOrder=n;}
    if(req.body?.image!==undefined){const image=String(req.body.image||"").trim();if(!/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(image)||image.length>12*1024*1024)return res.status(400).json({success:false,message:"Upload a valid cover image no larger than 9 MB"});update.image=image;}
    if(req.body?.videoUrl!==undefined||update.type==="video"){
      const value=req.body?.videoUrl!==undefined?req.body.videoUrl:(existing.videoUrl||"");
      const videoUrl=normalizeVipChannelVideoUrl(value);
      if((update.type||existing.type)==="video"&&videoUrl===null)return res.status(400).json({success:false,message:"Enter a valid public HTTPS video URL"});
      update.videoUrl=(update.type||existing.type)==="video"?(videoUrl||""):"";
    }
    if(req.body?.sortOrder!==undefined){const sortOrder=Number(req.body.sortOrder);if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:"Sort order must be from 0 to 9999"});update.sortOrder=sortOrder;}
    if(req.body?.active!==undefined)update.active=req.body.active===true||String(req.body.active).toLowerCase()==="true";
    update.updatedAt=new Date();
    const item=await VipChannelMedia.findByIdAndUpdate(req.params.id,{$set:update},{new:true,runValidators:true});
    res.set("Cache-Control","no-store");
    res.json({success:true,item:cleanVipChannelMedia(item.toObject())});
  }catch(e){console.error("Internal VIP Channel media update:",e.message);res.status(500).json({success:false,message:"Unable to update Sweet VIP Channel content"});}
});
app.delete("/api/internal/vip-channel/media/:id",async(req,res)=>{
  if(!authorizeVipChannelMediaBridge(req,res))return;
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid content id"});
    const item=await VipChannelMedia.findByIdAndDelete(req.params.id);
    if(!item)return res.status(404).json({success:false,message:"VIP Channel content not found"});
    res.json({success:true,deleted:true});
  }catch(e){console.error("Internal VIP Channel media delete:",e.message);res.status(500).json({success:false,message:"Unable to delete Sweet VIP Channel content"});}
});



/* Sweet VIP Channel global controls. Main-admin-only; legacy Zonguru settings are untouched. */
app.get("/api/admin/vip-channel/control-settings",auth,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
    const settings=await getVipChannelControlSettings();
    res.set("Cache-Control","no-store");
    res.json({success:true,settings});
  }catch(error){
    console.error("VIP Channel control settings read:",error.message);
    res.status(500).json({success:false,message:"Unable to load VIP Channel controls"});
  }
});
app.put("/api/admin/vip-channel/control-settings",auth,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
    const body=req.body||{},allowed=["maintenanceEnabled","registrationEnabled","loginEnabled","autoReplyEnabled","customerServicePhoto"];
    const changes={};
    for(const key of allowed){
      if(Object.prototype.hasOwnProperty.call(body,key)){
        if(key==="customerServicePhoto"){const photo=String(body[key]||"");if(photo&&(!/^data:image\/(jpeg|png|webp);base64,/.test(photo)||photo.length>1500000))return res.status(400).json({success:false,message:"Profile photo must be a JPEG, PNG or WebP image under 1 MB"});changes[key]=photo}else{if(typeof body[key]!=="boolean")return res.status(400).json({success:false,message:key+" must be true or false"});changes[key]=body[key]}
      }
    }
    if(!Object.keys(changes).length)return res.status(400).json({success:false,message:"No supported control settings were provided"});
    const current=await getVipChannelControlSettings();
    const next={maintenanceEnabled:current.maintenanceEnabled,registrationEnabled:current.registrationEnabled,loginEnabled:current.loginEnabled,autoReplyEnabled:current.autoReplyEnabled,...changes};
    const updatedAt=new Date();
    await PlatformSetting.findOneAndUpdate({key:"vip_channel_control"},{$set:{value:next,updatedAt}},{upsert:true,new:true,setDefaultsOnInsert:true});
    const forwarded=String(req.headers["x-forwarded-for"]||"").split(",")[0].trim();
    const ip=(forwarded||String(req.ip||"unknown")).replace(/^::ffff:/,"").slice(0,64);
    await VipChannelControlAudit.create({actor:String(req.auth.username||"main-admin").slice(0,100),changes,ip,createdAt:updatedAt});
    res.set("Cache-Control","no-store");
    res.json({success:true,settings:{...next,updatedAt},message:"Sweet VIP Channel controls updated"});
  }catch(error){
    console.error("VIP Channel control settings update:",error.message);
    res.status(500).json({success:false,message:"Unable to update VIP Channel controls"});
  }
});
app.get("/api/admin/vip-channel/control-audit",auth,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
    const limit=Math.min(100,Math.max(1,Number.parseInt(req.query.limit,10)||50));
    const records=await VipChannelControlAudit.find().sort({createdAt:-1}).limit(limit).lean();
    res.set("Cache-Control","no-store");
    res.json({success:true,records});
  }catch(error){
    console.error("VIP Channel control audit read:",error.message);
    res.status(500).json({success:false,message:"Unable to load control audit history"});
  }
});

/* Registration: NO email verification and NO Resend */
app.post("/api/auth/register",async(req,res)=>{
  try{
    const body=req.body||{};
    const username=String(body.username||"").trim();
    const email=emailOf(body.email);
    const phone=String(body.phone||"").trim();
    const password=String(body.password||"");
    const inviteCode=String(body.inviteCode||"").trim().toUpperCase();
    const isVipChannelRegistration=String(body.channel||"").trim().toLowerCase()==="vip-channel";
    if(isVipChannelRegistration){
      const control=await getVipChannelControlSettings();
      if(control.maintenanceEnabled)return res.status(503).json({success:false,maintenance:true,message:"Sweet VIP Channel is temporarily under maintenance. Please try again later."});
      if(!control.registrationEnabled)return res.status(403).json({success:false,message:"Sweet VIP Channel registration is temporarily disabled"});
    }
    const deviceId=String(body.deviceId||"").trim().toLowerCase();
    if(isVipChannelRegistration&&!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(deviceId))return res.status(400).json({success:false,message:"Unable to verify this device. Please refresh the page and try again."});
    const registrationDeviceHash=isVipChannelRegistration?crypto.createHash("sha256").update("sweet-device-v1:"+deviceId).digest("hex"):"";
    const registrationIp=requestDeviceDetails(req).ip;
    const registrationIpHash=isVipChannelRegistration?crypto.createHash("sha256").update("sweet-ip-v1:"+registrationIp).digest("hex"):"";
    if(isVipChannelRegistration){
      const alreadyPending=await SweetRegistrationRequest.findOne({registrationDeviceHash,status:"pending"}).select("_id").lean();
      if(alreadyPending)return res.status(202).json({success:true,pending:true,message:"Your registration request has been received. Your account will be reviewed and approved within 24 hours."});
    }
    let dateOfBirth=null;

    if(username.length<3)return res.status(400).json({success:false,message:"Username must be at least 3 characters"});
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({success:false,message:"Enter a valid email address"});
    if(phone.replace(/\D/g,"").length<6)return res.status(400).json({success:false,message:"Enter a valid phone number"});
    if(isVipChannelRegistration){
      const phoneDigits=phone.replace(/\D/g,"");
      if(phoneDigits.length<6||phoneDigits.length>15)return res.status(400).json({success:false,message:"Enter a valid phone number (6 to 15 digits)"});
      // Date of birth is no longer collected on the Sweet registration page.
      dateOfBirth=null;
    }
    if(password.length<6)return res.status(400).json({success:false,message:"Password must be at least 6 characters"});
    if(!inviteCode)return res.status(400).json({success:false,message:"Invite code is required to register"});

    if(await User.findOne({username}))return res.status(409).json({success:false,message:"Username is already registered"});
    if(await User.findOne({email}))return res.status(409).json({success:false,message:"This email is already registered"});
    if(isVipChannelRegistration&&await User.findOne({phone}))return res.status(409).json({success:false,message:"This phone number is already registered"});
    const deviceAlreadyUsed=isVipChannelRegistration?!!(await User.exists({registrationDeviceHash})):false;

    // VIP Channel codes live in their own collection and can never be used
    // to assign a user to a legacy Second Admin account (or vice versa).
    const vipInvite=isVipChannelRegistration
      ? await VipChannelInviteCode.findOne({code:inviteCode,active:true})
      : null;
    if(isVipChannelRegistration&&!vipInvite)
      return res.status(400).json({success:false,message:"Invalid or inactive VIP Channel invite code"});

    // Legacy Zonguru invite handling remains unchanged for normal registrations.
    const adminInvite=isVipChannelRegistration?null:await InviteCode.findOne({
      code:inviteCode,
      $or:[
        {active:true},
        {active:false,usedAt:{$ne:null}}
      ]
    });
    let referrer=null;
    let ownerAdminId=null;
    let ownerAdminUsername="";
    let vipChannelOwnerAdminId=null;
    let vipChannelOwnerAdminUsername="";

    if(vipInvite){
      vipChannelOwnerAdminId=String(vipInvite.ownerVipAdminId);
      vipChannelOwnerAdminUsername=String(vipInvite.ownerVipAdminUsername||"");
    }else if(adminInvite){
      ownerAdminId=adminInvite.ownerAdminId||null;
      ownerAdminUsername=adminInvite.ownerAdminUsername||"";
    }else{
      referrer=await User.findOne({referralCode:inviteCode,role:"user"});
      if(!referrer)return res.status(400).json({success:false,message:"Invalid or inactive invite code"});
      ownerAdminId=referrer.ownerAdminId||null;
      ownerAdminUsername=referrer.ownerAdminUsername||"";
    }


    if(isVipChannelRegistration&&deviceAlreadyUsed){
      try{
        await SweetRegistrationRequest.create({
          username,email,phone,dateOfBirth,passwordHash:hashPassword(password),inviteCode,
          registrationDeviceHash,registrationIpHash,
          vipChannelOwnerAdminId,vipChannelOwnerAdminUsername,
          status:"pending",requestedAt:new Date(),expiresAt:new Date(Date.now()+24*60*60*1000)
        });
      }catch(pendingError){
        if(pendingError?.code===11000){
          const existing=await SweetRegistrationRequest.findOne({registrationDeviceHash,status:"pending"}).select("_id").lean();
          if(existing)return res.status(202).json({success:true,pending:true,message:"Your registration request has been received. Your account will be reviewed and approved within 24 hours."});
        }
        throw pendingError;
      }
      return res.status(202).json({success:true,pending:true,message:"Your registration request has been received. Your account will be reviewed and approved within 24 hours."});
    }

    let referralCode;
    do{referralCode="ZG"+crypto.randomBytes(4).toString("hex").toUpperCase();}
    while(await User.findOne({referralCode}));

    const user=await User.create({
      username,email,phone,dateOfBirth,emailVerified:true,passwordHash:hashPassword(password),
      avatarUrl:"", // New accounts never inherit or receive a default profile photo.
      referralCode,
      referredBy:referrer?.referralCode||null,
      ownerAdminId,ownerAdminUsername,
      inviteCodeUsed:inviteCode,
      vipChannelOwnerAdminId,vipChannelOwnerAdminUsername,
      vipChannelInviteCodeUsed:vipInvite?inviteCode:"",
      ...(isVipChannelRegistration?{registrationDeviceHash,registrationIpHash}:{}),
      creditPoints:vipInvite?100:0,
      referralBonus:0
    });

    if(vipInvite){
      await VipChannelInviteCode.updateOne({_id:vipInvite._id,active:true},{$inc:{useCount:1}});
    }

    if(adminInvite){
      // Track usage without consuming the shared code.
      // $inc is atomic for a single MongoDB document.
      await InviteCode.updateOne(
        {_id:adminInvite._id},
        {
          $inc:{useCount:1},
          $set:{active:true,usedBy:adminInvite.usedBy||user._id,lastUsedAt:new Date()}
        }
      );
    }

    if(referrer){
      const inviterWallet=walletMap(referrer);
      const referralRewardUSDT=5;
      setWalletBalance(referrer,"USDT",Number((Number(inviterWallet.USDT||0)+referralRewardUSDT).toFixed(2)));
      syncLegacyBalance(referrer);
      referrer.referralBonus=Number((Number(referrer.referralBonus||0)+referralRewardUSDT).toFixed(2));
      await referrer.save();
      await Transaction.create({
        userId:referrer._id,type:"referral_bonus",amount:referralRewardUSDT,currency:"USDT",
        convertedAmountUSDT:referralRewardUSDT,status:"approved",reserved:false,
        note:"Referral reward for inviting "+username,reviewedAt:new Date()
      });
      await Message.create({
        userId:referrer._id,
        subject:"Referral Bonus",
        text:"A friend registered with your invite code. 5.00 USDT has been added to your balance."
      });
    }

    await Message.create({
      userId:user._id,
      subject:"Welcome to Zonguru",
      text:referrer
        ?"Welcome to Zonguru. Your invite was accepted and 20 bonus points have been added to your account."
        :"Your Zonguru account has been created successfully."
    });
    const registrationAt=new Date();
    const registrationDetails=requestDeviceDetails(req);
    await recordAdminActivity("register",user,req);
    // Private security notification for the newly registered account.
    try{
      await Notification.create({
        userId:user._id,type:"register_security",title:"New registration",
        text:"Your Zonguru account was registered successfully.",
        metadata:{registeredAt:registrationAt,device:registrationDetails.device,ip:registrationDetails.ip},
        read:false,createdAt:registrationAt
      });
    }catch(notificationError){console.error("registration security notification failed",notificationError.message);}
    res.json({success:true,message:"Registration successful",token:signUser(user),user:publicUser(user)});
  }catch(e){
    console.error("register",e);
    res.status(500).json({success:false,message:e.message||"Registration failed"});
  }
});
/* Login: username/email OR phone number + password */
/* Dedicated staging admin login. Credentials are supplied via Render environment variables. */
app.post("/api/admin/login",async(req,res)=>{
 try{
  const username=String(req.body?.username||"").trim();const password=String(req.body?.password||"");
  const expectedUsername=String(process.env.STAGING_ADMIN_USERNAME||"admin");const expectedPassword=String(process.env.STAGING_ADMIN_PASSWORD||"");
  if(!expectedPassword)return res.status(503).json({success:false,message:"Staging admin password is not configured"});
  if(username!==expectedUsername||password!==expectedPassword)return res.status(401).json({success:false,message:"Invalid admin credentials"});
  const admin={id:"staging-superadmin",username:expectedUsername,role:"admin",adminType:"superadmin",roleLabel:"Main Admin",displayName:"Owner"};
  const token=jwt.sign(admin,JWT_SECRET,{expiresIn:"12h"});res.set("Cache-Control","no-store");res.json({success:true,token,admin:{username:admin.username,adminType:admin.adminType,roleLabel:admin.roleLabel,displayName:admin.displayName}});
 }catch(e){console.error("staging admin login",e);res.status(500).json({success:false,message:"Admin login failed"});}
});
app.get("/api/admin/me",auth,async(req,res)=>{
 if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Admin only"});
 res.set("Cache-Control","no-store");res.json({success:true,admin:{username:req.auth.username,adminType:"superadmin",roleLabel:"Main Admin",displayName:"Owner"}});
});

app.post("/api/auth/login",async(req,res)=>{
  const loginStartedAt=Date.now();
  console.log("[vip-login] request received", { method:req.method, origin:req.headers.origin||"none" });
  try{
    const username=String(req.body?.username||"").trim();
    const loginType=String(req.body?.loginType||"email").toLowerCase();
    const password=String(req.body?.password||"");
    let user=null;
    console.log("[vip-login] identity lookup started", { loginType });

    if(loginType==="phone"){
      const digits=username.replace(/\D/g,"");
      if(digits.length<6)
        return res.status(400).json({success:false,message:"Enter a valid phone number"});
      const phonePattern=new RegExp("^\\+?[\\s().-]*"+digits.split("").join("[\\s().-]*")+"$");
      const phoneMatches=await User.find({phone:phonePattern}).limit(2).maxTimeMS(10000).lean();
      if(phoneMatches.length>1)
        return res.status(409).json({success:false,message:"This phone number is linked to more than one account. Please use email or username."});
      user=phoneMatches[0]||null;
    }else{
      user=await User.findOne({
        $or:[{username},{email:emailOf(username)}]
      }).maxTimeMS(10000).lean();
    }

    console.log("[vip-login] identity lookup finished", { found:!!user, elapsedMs:Date.now()-loginStartedAt });
    if(!user||!(await verifyPasswordAsync(password,user.passwordHash))){
      console.log("[vip-login] credentials rejected", { elapsedMs:Date.now()-loginStartedAt });
      return res.status(401).json({success:false,message:"Invalid login details or password"});
    }
    console.log("[vip-login] password verified", { elapsedMs:Date.now()-loginStartedAt });
    if(user.vipChannelOwnerAdminId){
      const control=await getVipChannelControlSettings();
      if(control.maintenanceEnabled||!control.loginEnabled){
        return res.status(503).json({success:false,maintenance:control.maintenanceEnabled,message:control.maintenanceEnabled?"Sweet VIP Channel is temporarily under maintenance. Please try again later.":"Sweet VIP Channel login is temporarily disabled"});
      }
    }

    if(!user.emailVerified){
      // Email auto-verification is a compatibility update, not part of the
      // authentication critical path. Never hold a valid login response open
      // while this supplementary MongoDB write completes.
      user.emailVerified=true;
      void User.updateOne({_id:user._id},{$set:{emailVerified:true}}).catch(saveError=>{
        console.error("[vip-login] email verification background update failed", {
          message:saveError?.message, code:saveError?.code
        });
      });
    }

    // Keep the authentication response completely independent from optional
    // audit/notification database writes. Build a plain JSON payload and send
    // it immediately after password verification.
    console.log("[vip-login] token signing started", { elapsedMs:Date.now()-loginStartedAt });
    const token=signUser(user);
    console.log("[vip-login] token signing finished", { elapsedMs:Date.now()-loginStartedAt });
    const responseUser=publicUser(user);
    // Login should return quickly even when the account has a large base64 avatar.
    // The full avatar remains available from the authenticated profile endpoint.
    responseUser.avatarUrl="";
    console.log("[vip-login] public user projection finished", { elapsedMs:Date.now()-loginStartedAt });
    const payload={success:true,token,user:responseUser};
    const responseBody=JSON.stringify(payload);
    console.log("[vip-login] response serialization finished", { elapsedMs:Date.now()-loginStartedAt, bytes:Buffer.byteLength(responseBody) });
    console.log("[vip-login] response prepared", { elapsedMs:Date.now()-loginStartedAt });
    res.on("finish",()=>console.log("[vip-login] http response finished", { status:res.statusCode, elapsedMs:Date.now()-loginStartedAt }));
    res.on("close",()=>{ if(!res.writableEnded) console.error("[vip-login] http response closed before completion", { elapsedMs:Date.now()-loginStartedAt }); });
    res.status(200).set("Cache-Control","no-store").type("application/json").set("Content-Length",String(Buffer.byteLength(responseBody))).end(responseBody);
    console.log("[vip-login] response end called", { elapsedMs:Date.now()-loginStartedAt });

    // Supplementary records run only after the response has been handed off.
    setImmediate(()=>{
      const loginAt=new Date();
      const requestDetails=requestDeviceDetails(req);
      void recordAdminActivity("login",user,req);
      void Notification.create({userId:user._id,type:"login_security",title:"New login",text:"A login to your account was recorded.",metadata:{loginAt,device:requestDetails.device,ip:requestDetails.ip}})
        .catch(logError=>console.error("login security notification failed",logError.message));
    });
  }catch(e){
    console.error("[vip-login] failed", { message:e?.message, code:e?.code, elapsedMs:Date.now()-loginStartedAt });
    const timedOut=e?.code===50||/timed out|timeout|buffering timed out/i.test(String(e?.message||""));
    res.status(timedOut?503:500).json({success:false,message:timedOut?"Login service is busy. Please try again.":"Login failed"});
  }
});

const SUPPORTED_CURRENCIES=["USDT","USD","MXN","EUR","GBP","CAD","AUD","JPY","CNY","SGD","THB","MYR","BRL","INR","EGP","ARS","PKR"];
// Rates are expressed as units of the currency per 1 USDT.
// Wallet balances remain stored in their native currency.
const CURRENCY_RATES={MXN:18.5,USD:1,EUR:0.86,GBP:0.75,CAD:1.38,AUD:1.51,JPY:148,CNY:7.1,SGD:1.28,THB:32.5,MYR:4.25,BRL:5.35,INR:88,EGP:51.75,ARS:1400,PKR:280};
function normCurrency(v){const x=String(v||"USDT").trim().toUpperCase();return SUPPORTED_CURRENCIES.includes(x)?x:"USDT";}
function convertCurrencyAmount(amount,fromCurrency,toCurrency){
  const n=Number(amount);
  const from=normCurrency(fromCurrency),to=normCurrency(toCurrency);
  if(!Number.isFinite(n))return 0;
  if(from===to)return n;
  const fromRate=from==="USDT"?1:Number(CURRENCY_RATES[from]||1);
  const toRate=to==="USDT"?1:Number(CURRENCY_RATES[to]||1);
  return (n/fromRate)*toRate;
}
function walletMap(user){
  const raw=(user.balances&&typeof user.balances==="object"&&!Array.isArray(user.balances))?user.balances:{};
  const keys=Object.keys(raw).filter(k=>SUPPORTED_CURRENCIES.includes(String(k).toUpperCase())&&Number.isFinite(Number(raw[k])));
  // USDT is the one canonical stored balance. If it exists, never add legacy
  // display-currency values to it, or the same funds can be counted twice.
  const usdtKey=keys.find(k=>String(k).toUpperCase()==="USDT");
  let primaryUSDT=0;
  if(usdtKey!==undefined){
    primaryUSDT=Number(raw[usdtKey]||0);
  }else if(keys.length){
    primaryUSDT=keys.reduce((sum,k)=>sum+convertCurrencyAmount(Number(raw[k]||0),k,"USDT"),0);
  }else{
    const cur=normCurrency(user.currency);
    const legacy=Number(user.balance||0);
    primaryUSDT=cur==="USDT"?legacy:convertCurrencyAmount(legacy,cur,"USDT");
  }
  return {USDT:Number(Number(primaryUSDT||0).toFixed(2))};
}
function normalizeWalletState(user){
  const w=walletMap(user);
  user.balances={USDT:Number(w.USDT||0)};
  user.balance=Number(w.USDT||0);
  return user.balances;
}
async function normalizeAllUserWallets(){
  const users=await User.find({}).lean();
  let fixed=0;
  for(const raw of users){
    const w=walletMap(raw);
    const next=Number(w.USDT||0);
    const before=Number(raw.balance||0);
    const beforeWallet=JSON.stringify(raw.balances||{});
    const normalized={USDT:next};
    const changed=before!==next || beforeWallet!==JSON.stringify(normalized);
    if(changed){
      await User.updateOne({_id:raw._id},{$set:{balances:normalized,balance:next}});
      fixed++;
    }
  }
  console.log("Primary USDT wallet synchronization complete:",fixed,"users normalized");
}
function setWalletBalance(user,currency,amount){
  const cur=normCurrency(currency),w=walletMap(user);
  const n=Number(amount);
  if(!Number.isFinite(n)||n<0)throw new Error("Invalid balance amount");
  w[cur]=Number(n.toFixed(2));
  user.balances={USDT:Number(w.USDT||0)};
  user.balance=Number(w.USDT||0);
}
function syncLegacyBalance(user){
  const w=walletMap(user);
  user.balances={USDT:Number(w.USDT||0)};
  user.balance=Number(w.USDT||0);
}
function applyInsufficientBalanceCredit(user, amountUSDT){
  const credit=Number(amountUSDT);
  if(!user || !user.insufficientBalanceEnabled || !Number.isFinite(credit) || credit<=0) return;
  const configured=Math.max(0,Number(user.insufficientBalanceRequiredAmount||0));
  const stored=Number(user.insufficientBalanceRemainingAmount);
  const remaining=Number.isFinite(stored) && stored>=0 ? stored : configured;
  user.insufficientBalanceRemainingAmount=Number(Math.max(0,remaining-credit).toFixed(2));
}
function auth(req,res,next){
  try{
    const h=req.headers.authorization||"";
    const token=h.startsWith("Bearer ")?h.slice(7):"";
    if(!token)return res.status(401).json({success:false,message:"Unauthorized"});
    req.auth=jwt.verify(token,JWT_SECRET);
    next();
  }catch{
    res.status(401).json({success:false,message:"Invalid or expired token"});
  }
}
function admin(req,res,next){
  if(req.auth?.role!=="admin")
    return res.status(403).json({success:false,message:"Admin only"});
  next();
}

function yangonProfitWindows(now=new Date()){
  const parts=new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Yangon",year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(now);
  const p=Object.fromEntries(parts.map(x=>[x.type,x.value]));
  const y=Number(p.year),m=Number(p.month),d=Number(p.day),offsetMs=390*60*1000;
  const localMidnight=Date.UTC(y,m-1,d)-offsetMs;
  const weekday=new Date(Date.UTC(y,m-1,d)).getUTCDay();
  const daysSinceMonday=(weekday+6)%7;
  return {dayStart:new Date(localMidnight),weekStart:new Date(localMidnight-daysSinceMonday*86400000),monthStart:new Date(Date.UTC(y,m-1,1)-offsetMs)};
}
async function userProfitPeriods(userId,now=new Date()){
  const w=yangonProfitWindows(now);
  const queryStart=w.weekStart.getTime()<w.monthStart.getTime()?w.weekStart:w.monthStart;
  const rows=await Order.find({userId,status:"completed",createdAt:{$gte:queryStart}}).select("commission createdAt").lean();
  let today=0,week=0,month=0;
  for(const row of rows){const t=new Date(row.createdAt||0).getTime(),profit=Number(row.commission||0);if(!Number.isFinite(profit))continue;if(t>=w.monthStart.getTime())month+=profit;if(t>=w.weekStart.getTime())week+=profit;if(t>=w.dayStart.getTime())today+=profit;}
  return {todayProfit:Number(today.toFixed(2)),weeklyProfit:Number(week.toFixed(2)),monthlyProfit:Number(month.toFixed(2))};
}

async function vipChannelAccess(req,res,next){
  try{
    if(!req.auth?.id||req.auth.role!=="user")return res.status(403).json({success:false,message:"Platform user account required"});
    const user=await User.findById(req.auth.id).select("vipChannelSuspended vipChannelOwnerAdminId").lean();
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(user.vipChannelSuspended)return res.status(403).json({success:false,message:"VIP Channel access has been suspended by your administrator"});
    if(user.vipChannelOwnerAdminId){
      const owner=await VipChannelAdmin.findOne({_id:user.vipChannelOwnerAdminId,active:true}).select("_id").lean();
      if(!owner)return res.status(403).json({success:false,message:"Your VIP Channel administrator account is inactive"});
    }
    req.vipChannelAccess={id:String(req.auth.id),scope:"vip-channel",method:"platform-auth"};
    next();
  }catch(error){
    console.error("VIP Channel access check",error);
    res.status(500).json({success:false,message:"Unable to verify VIP Channel access"});
  }
}
function vipChannelUserOnly(req,res){
  if(req.auth?.role!=="user"){res.status(403).json({success:false,message:"Platform user account required"});return false;}
  return true;
}

// Shared Main Admin media is visible to every signed-in, non-suspended platform
// user. Do not block the public shared gallery because a user's assigned VIP
// Admin was later deactivated; admin ownership controls admin tools, not feed visibility.
async function vipChannelMediaAccess(req,res,next){
  try{
    if(!req.auth?.id||req.auth.role!=="user")
      return res.status(403).json({success:false,message:"Platform user account required"});
    const user=await User.findById(req.auth.id).select("vipChannelSuspended").lean();
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(user.vipChannelSuspended)
      return res.status(403).json({success:false,message:"VIP Channel access has been suspended by your administrator"});
    req.vipChannelAccess={id:String(req.auth.id),scope:"vip-channel",method:"shared-media"};
    next();
  }catch(error){
    console.error("VIP Channel shared media access check",error);
    res.status(500).json({success:false,message:"Unable to verify VIP Channel media access"});
  }
}

function guestSupportAuth(req,res,next){
  try{
    const raw=String(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
    if(!raw)return res.status(401).json({success:false,message:"Guest session required"});
    const payload=jwt.verify(raw,JWT_SECRET);
    if(payload.role!=="vip_channel_guest"||!payload.id)return res.status(401).json({success:false,message:"Invalid guest session"});
    req.guestSupportId=String(payload.id);
    next();
  }catch{return res.status(401).json({success:false,message:"Guest session expired. Please reopen Guest Mode."});}
}
app.post("/api/vip-channel/guest-support/start",async(req,res)=>{
  try{
    const guestKey=String(req.body?.guestKey||"").trim();
    if(!/^[a-f0-9-]{30,50}$/i.test(guestKey))return res.status(400).json({success:false,message:"Invalid guest device key"});
    const guestKeyHash=crypto.createHash("sha256").update("sweet-vip-guest-v1:"+guestKey).digest("hex");
    let guest=await VipGuestSupportSession.findOne({guestKeyHash,active:true});
    if(!guest){
      guest=await VipGuestSupportSession.create({guestKeyHash,publicId:"GUEST-"+crypto.randomBytes(4).toString("hex").toUpperCase(),active:true,lastSeenAt:new Date()});
    }else{
      guest.lastSeenAt=new Date();await guest.save();
    }
    const token=jwt.sign({id:String(guest._id),role:"vip_channel_guest",publicId:guest.publicId},JWT_SECRET,{expiresIn:"90d"});
    res.set("Cache-Control","no-store");
    res.json({success:true,token,guest:{id:String(guest._id),publicId:guest.publicId}});
  }catch(e){console.error("VIP guest support start:",e.message);res.status(500).json({success:false,message:"Unable to start Guest Customer Service"});}
});
app.get("/api/vip-channel/guest-support/messages",guestSupportAuth,async(req,res)=>{
  try{
    const guest=await VipGuestSupportSession.findOne({_id:req.guestSupportId,active:true}).lean();
    if(!guest)return res.status(401).json({success:false,message:"Guest session is no longer active"});
    const messages=await VipGuestSupportMessage.find({guestId:guest._id}).sort({createdAt:1}).limit(1000).lean();
    await VipGuestSupportMessage.updateMany({guestId:guest._id,sender:"admin",read:false},{$set:{read:true}});
    await VipGuestSupportSession.updateOne({_id:guest._id},{$set:{lastSeenAt:new Date()}});
    res.set("Cache-Control","no-store");res.json({success:true,guest:{publicId:guest.publicId},messages});
  }catch(e){res.status(500).json({success:false,message:"Unable to load Guest Customer Service messages"});}
});
app.post("/api/vip-channel/guest-support/messages",guestSupportAuth,async(req,res)=>{
  try{
    const guest=await VipGuestSupportSession.findOne({_id:req.guestSupportId,active:true});
    if(!guest)return res.status(401).json({success:false,message:"Guest session is no longer active"});
    const text=String(req.body?.text||"").trim();
    if(!text)return res.status(400).json({success:false,message:"Please enter a message"});
    if(text.length>2000)return res.status(400).json({success:false,message:"Message is too long"});
    const recent=await VipGuestSupportMessage.countDocuments({guestId:guest._id,sender:"guest",createdAt:{$gte:new Date(Date.now()-60000)}});
    if(recent>=10)return res.status(429).json({success:false,message:"Please wait before sending more messages"});
    const message=await VipGuestSupportMessage.create({guestId:guest._id,sender:"guest",text,read:false,createdAt:new Date()});
    guest.lastSeenAt=new Date();await guest.save();
    res.status(201).json({success:true,message});
  }catch(e){res.status(500).json({success:false,message:"Unable to send Guest Customer Service message"});}
});
app.get("/api/internal/vip-channel/guest-chats",async(req,res)=>{
  const key=String(req.headers["x-deposit-settings-key"]||"");
  if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY)return res.status(401).json({success:false,message:"Unauthorized"});
  try{
    const guests=await VipGuestSupportSession.find({active:true}).sort({lastSeenAt:-1,createdAt:-1}).limit(1000).lean();
    const ids=guests.map(g=>g._id);
    const [latest,unread]=ids.length?await Promise.all([
      VipGuestSupportMessage.aggregate([{$match:{guestId:{$in:ids}}},{$sort:{createdAt:-1,_id:-1}},{$group:{_id:"$guestId",latestMessage:{$first:{text:"$text",sender:"$sender",createdAt:"$createdAt"}}}}]),
      VipGuestSupportMessage.aggregate([{$match:{guestId:{$in:ids},sender:"guest",read:false}},{$group:{_id:"$guestId",unreadCount:{$sum:1}}}])
    ]):[[],[]];
    const lm=new Map(latest.map(x=>[String(x._id),x.latestMessage])),um=new Map(unread.map(x=>[String(x._id),Number(x.unreadCount||0)]));
    res.set("Cache-Control","no-store");res.json({success:true,chats:guests.map(g=>({guestId:String(g._id),publicId:g.publicId,username:"Guest User",isGuest:true,latestMessage:lm.get(String(g._id))||null,unreadCount:um.get(String(g._id))||0,lastSeenAt:g.lastSeenAt}))});
  }catch(e){res.status(500).json({success:false,message:"Unable to load guest chats"});}
});
app.get("/api/internal/vip-channel/guest-chats/:guestId",async(req,res)=>{
  const key=String(req.headers["x-deposit-settings-key"]||"");
  if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY)return res.status(401).json({success:false,message:"Unauthorized"});
  try{
    if(!mongoose.isValidObjectId(req.params.guestId))return res.status(400).json({success:false,message:"Invalid guest id"});
    const guest=await VipGuestSupportSession.findOne({_id:req.params.guestId,active:true}).lean();
    if(!guest)return res.status(404).json({success:false,message:"Guest conversation not found"});
    const messages=await VipGuestSupportMessage.find({guestId:guest._id}).sort({createdAt:1}).limit(1000).lean();
    await VipGuestSupportMessage.updateMany({guestId:guest._id,sender:"guest",read:false},{$set:{read:true}});
    res.set("Cache-Control","no-store");res.json({success:true,guest:{id:String(guest._id),publicId:guest.publicId,username:"Guest User"},messages});
  }catch(e){res.status(500).json({success:false,message:"Unable to load guest conversation"});}
});
app.post("/api/internal/vip-channel/guest-chats/:guestId/reply",async(req,res)=>{
  const key=String(req.headers["x-deposit-settings-key"]||"");
  if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY)return res.status(401).json({success:false,message:"Unauthorized"});
  try{
    const guest=await VipGuestSupportSession.findOne({_id:req.params.guestId,active:true});
    if(!guest)return res.status(404).json({success:false,message:"Guest conversation not found"});
    const text=String(req.body?.text||"").trim();
    if(!text)return res.status(400).json({success:false,message:"Reply is required"});
    if(text.length>2000)return res.status(400).json({success:false,message:"Reply is too long"});
    const message=await VipGuestSupportMessage.create({guestId:guest._id,sender:"admin",senderName:String(req.body?.adminName||"Customer Service").slice(0,80),text,read:false,createdAt:new Date()});
    res.status(201).json({success:true,message});
  }catch(e){res.status(500).json({success:false,message:"Unable to send guest reply"});}
});

app.get("/api/me/vip-channel/support",auth,vipChannelAccess,async(req,res)=>{
  if(!vipChannelUserOnly(req,res))return;
  try{
    const user=await User.findById(req.auth.id).select("vipChannelOwnerAdminId").lean();
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const ownerId=String(user.vipChannelOwnerAdminId||"");
    const owner=ownerId?await VipChannelAdmin.findOne({_id:ownerId,active:true}).select("supportTelegramUrl").lean():null;
    res.set("Cache-Control","no-store");
    res.json({success:true,telegramUrl:String(owner?.supportTelegramUrl||"https://t.me/Zonguru_support")});
  }catch(e){
    console.error("VIP Channel customer service lookup",e);
    res.status(500).json({success:false,message:"Unable to load VIP Channel customer service"});
  }
});

async function settleDueActivations(){
 const due=await Activation.find({status:{$in:["active","failed_pending","success_pending"]},completesAt:{$lte:new Date()}}).select("_id").limit(150).lean();
 for(const row of due){
  let session;
  try{
   session=await mongoose.startSession();
   await session.withTransaction(async()=>{
    const current=await Activation.findById(row._id).session(session);
    if(!current||!["active","failed_pending","success_pending"].includes(current.status)||new Date(current.completesAt)>new Date())return;
    const wasFailed=current.status==="failed_pending";
    const nextStatus=wasFailed?"failed":"completed";
    const activation=await Activation.findOneAndUpdate({_id:row._id,status:current.status,completesAt:{$lte:new Date()}},{$set:{status:nextStatus,completedAt:new Date()}},{new:true,session});
    if(!activation)return;
    const user=await User.findById(activation.userId).session(session);
    if(!user)throw new Error("Activation owner not found");
    const wallet=walletMap(user);
    if(wasFailed){
     // Failed activations keep the original debit; do not refund the principal.
     await Notification.create([{userId:user._id,type:"activation_failed",title:"Activation Failed",text:"Your activation was failed.",metadata:{activationId:String(activation._id),orderNumber:activation.orderNumber}}],{session});
    }else{
     const credit=Number((Number(activation.amountUSDT)+Number(activation.profitUSDT)).toFixed(2));
     setWalletBalance(user,"USDT",Number((Number(wallet.USDT||0)+credit).toFixed(2)));
     user.totalProfit=Number((Number(user.totalProfit||0)+Number(activation.profitUSDT||0)).toFixed(2));
     syncLegacyBalance(user);
     await user.save({session});
     await Transaction.create([{userId:user._id,type:"activation_return",amount:credit,currency:"USDT",convertedAmountUSDT:credit,status:"approved",note:"VIP Channel activation completed: "+activation.orderNumber}],{session});
     await Notification.create([{userId:user._id,type:"activation_completed",title:"Activation Successful",text:"Your activation has completed. Principal and configured profit were credited to your balance.",metadata:{activationId:String(activation._id),orderNumber:activation.orderNumber,profitUSDT:activation.profitUSDT}}],{session});
    }
   });
  }catch(e){console.error("Settle VIP Channel activation",row._id,e.message);}
  finally{if(session)await session.endSession();}
 }
}
// Settle activations on the server even when the user closes the browser.
const vipActivationSettlementTimer=setInterval(()=>{
 if(mongoose.connection.readyState===1)settleDueActivations().catch(e=>console.error("VIP Channel activation scheduler",e));
},15000);
if(typeof vipActivationSettlementTimer.unref==="function")vipActivationSettlementTimer.unref();
// Failed-pending activations remain visible as active work until completesAt is reached.
// One deterministic five-minute order cycle shared by every Sweet user.
// The cycle is derived from UTC server time, so it continues across restarts and
// does not depend on anyone opening the Activation Page.
const VIP_GLOBAL_ORDER_EPOCH=Date.UTC(2026,0,1,0,0,0);
const VIP_GLOBAL_ORDER_INTERVAL_MS=5*60*1000;
function getVipChannelGlobalOrder(nowMs=Date.now()){
 const cycle=Math.max(0,Math.floor((nowMs-VIP_GLOBAL_ORDER_EPOCH)/VIP_GLOBAL_ORDER_INTERVAL_MS));
 const startsAt=VIP_GLOBAL_ORDER_EPOCH+cycle*VIP_GLOBAL_ORDER_INTERVAL_MS;
 const endsAt=startsAt+VIP_GLOBAL_ORDER_INTERVAL_MS;
 return {orderId:String(1000000000+(cycle%9000000000)).padStart(10,'0'),startsAt,endsAt,serverNow:nowMs,intervalSeconds:300};
}
app.get("/api/me/vip-channel/global-order",auth,vipChannelAccess,async(req,res)=>{
 if(!vipChannelUserOnly(req,res))return;
 res.set("Cache-Control","no-store, no-cache, must-revalidate");
 res.json({success:true,...getVipChannelGlobalOrder()});
});
app.get("/api/me/vip-channel/activations",auth,vipChannelAccess,async(req,res)=>{
 if(!vipChannelUserOnly(req,res))return;
 try{
  await settleDueActivations();
  const [items,user]=await Promise.all([
   Activation.find({userId:req.auth.id}).sort({startedAt:-1}).limit(100).lean(),
   User.findById(req.auth.id)
  ]);
  const active=items.find(x=>["active","failed_pending","success_pending"].includes(String(x.status||"")))||null;
  res.set("Cache-Control","no-store");
  res.json({success:true,items,active,balanceUSDT:Number(walletMap(user||{}).USDT||0)});
 }catch(e){console.error("Load VIP Channel activations",e);res.status(500).json({success:false,message:"Unable to load activation records"});}
});
app.post("/api/me/vip-channel/activations",auth,vipChannelAccess,async(req,res)=>{
 if(!vipChannelUserOnly(req,res))return;
 let session;
 try{
  const amount=Number(req.body?.amount),currency=normCurrency(req.body?.currency||"USDT");
  if(!Number.isFinite(amount)||amount<=0)return res.status(400).json({success:false,message:"Enter a valid activation amount"});
  const choices=Array.isArray(req.body?.choices)?req.body.choices:[String(req.body?.choice||"Pure")];
  const allowedChoices=["Pure","Sexy","Cute","Fetish"];
  if(!choices.length||choices.length>4||new Set(choices).size!==choices.length||choices.some(choice=>!allowedChoices.includes(choice)))
   return res.status(400).json({success:false,message:"Choose between 1 and 4 valid activation items"});
  const amountUSDT=Number(convertCurrencyAmount(amount,currency,"USDT").toFixed(2));
  if(!Number.isFinite(amountUSDT)||amountUSDT<=0)return res.status(400).json({success:false,message:"Invalid converted activation amount"});
  const totalAmountUSDT=Number((amountUSDT*choices.length).toFixed(2));
  const activationOwner=await User.findById(req.auth.id).select("vipChannelOwnerAdminId vipChannelProfitRate").lean();
  if(!activationOwner)return res.status(404).json({success:false,message:"User not found"});
  let rate=3,minActivationUSDT=0.01,maxActivationUSDT=Number.MAX_SAFE_INTEGER;
  if(activationOwner.vipChannelOwnerAdminId){
   const vipAdmin=await VipChannelAdmin.findOne({_id:activationOwner.vipChannelOwnerAdminId,active:true}).lean();
   if(!vipAdmin)return res.status(403).json({success:false,message:"Your VIP Channel administrator account is inactive"});
   rate=Number(vipAdmin.profitRate??3);
   minActivationUSDT=Number(vipAdmin.minActivationUSDT??1);
   maxActivationUSDT=Number(vipAdmin.maxActivationUSDT??100000);
  }else{
   const setting=await PlatformSetting.findOne({key:"vip_channel_activation_profit"}).lean();
   rate=Number(setting?.value?.rate??3);
  }
  if(activationOwner.vipChannelProfitRate!==null&&activationOwner.vipChannelProfitRate!==undefined)rate=Number(activationOwner.vipChannelProfitRate);
  if(!Number.isFinite(rate)||rate<0||rate>100)return res.status(503).json({success:false,message:"Activation profit rate is not configured"});
  if(amountUSDT<minActivationUSDT||amountUSDT>maxActivationUSDT)
   return res.status(400).json({success:false,message:"Activation amount is outside the allowed range",minActivationUSDT,maxActivationUSDT});
  session=await mongoose.startSession();let created=[],assignedGlobalOrder=null;
  await session.withTransaction(async()=>{
   const user=await User.findById(req.auth.id).session(session);
   if(!user||user.role!=="user")throw Object.assign(new Error("User not found"),{status:404});
   // Assign all activations to the same server-authoritative five-minute global cycle.
   assignedGlobalOrder=getVipChannelGlobalOrder();
   const startedAt=new Date(assignedGlobalOrder.serverNow);
   const completesAt=new Date(assignedGlobalOrder.endsAt);
   // Allow multiple independent active orders for the same user.
   const wallet=walletMap(user),available=Number(wallet.USDT||0);
   if(available<totalAmountUSDT)throw Object.assign(new Error("Insufficient balance"),{status:400});
   setWalletBalance(user,"USDT",Number((available-totalAmountUSDT).toFixed(2)));
   syncLegacyBalance(user);await user.save({session});
   const docs=choices.map(choice=>({
    userId:user._id,activationId:generateNumericRecordId(),orderNumber:assignedGlobalOrder.orderId,
    title:String(req.body?.title||"VIP Channel Activation").slice(0,120),choice,
    amountUSDT,displayAmount:Number(amount.toFixed(2)),currency,profitRate:rate,
    profitUSDT:Number((amountUSDT*rate/100).toFixed(2)),status:"active",startedAt,completesAt
   }));

   created=await Activation.create(docs,{session,ordered:true});
   await Transaction.create(created.map(activation=>({
    userId:user._id,type:"activation_debit",amount,currency,convertedAmountUSDT:amountUSDT,status:"approved",
    note:"VIP Channel activation started: "+activation.orderNumber+" ("+activation.choice+")"
   })),{session,ordered:true});
  });
  const refreshedUser=await User.findById(req.auth.id).lean();
  res.set("Cache-Control","no-store");
  res.status(201).json({success:true,activation:created[0],activations:created,globalOrder:assignedGlobalOrder,balanceUSDT:Number(Number(walletMap(refreshedUser||{}).USDT||0).toFixed(2)),message:"Activation Successful"});
 }catch(e){console.error("Start VIP Channel activation",e);res.status(e.status||500).json({success:false,message:e.message||"Unable to start activation"});}
 finally{if(session)await session.endSession();}
});
app.get("/api/admin/vip-channel/activation-settings",auth,admin,async(req,res)=>{
 if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
 try{const s=await PlatformSetting.findOne({key:"vip_channel_activation_profit"}).lean();res.set("Cache-Control","no-store");res.json({success:true,rate:Number(s?.value?.rate??3),allowedRates:[3,6,9,12,25]});}catch(e){res.status(500).json({success:false,message:"Unable to load activation settings"});}
});
app.put("/api/admin/vip-channel/activation-settings",auth,admin,async(req,res)=>{
 if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
 try{const rate=Number(req.body?.rate);if(![3,6,9,12,25].includes(rate))return res.status(400).json({success:false,message:"Choose 3%, 6%, 9%, 12% or 25%"});const setting=await PlatformSetting.findOneAndUpdate({key:"vip_channel_activation_profit"},{$set:{value:{rate},updatedAt:new Date()}},{upsert:true,new:true,setDefaultsOnInsert:true});res.json({success:true,rate:Number(setting.value.rate)});}catch(e){console.error("Save activation settings",e);res.status(500).json({success:false,message:"Unable to save activation settings"});}
});

// Main-admin-only gallery management for VIP Channel media.
app.get("/api/admin/vip-channel",auth,admin,async(req,res)=>{
 if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
 try{const items=sortVipChannelMedia(await VipChannelMedia.find({}).lean());res.set("Cache-Control","no-store");res.json({success:true,items:items.map(cleanVipChannelMedia)});}
 catch(e){console.error("List VIP Channel media",e);res.status(500).json({success:false,message:"Unable to load VIP Channel images"});}
});
app.post("/api/admin/vip-channel/items",auth,admin,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
   const type=String(req.body?.type||"");const title=String(req.body?.title||"").trim();const caption=String(req.body?.caption||"").trim();const image=String(req.body?.image||"").trim();let videoUrl=String(req.body?.videoUrl||"").trim();const sortOrder=Number(req.body?.sortOrder||0);
   if(!["banner","entry","gallery","video"].includes(type))return res.status(400).json({success:false,message:"Choose a valid content type"});
   if(!title||title.length>120||caption.length>240)return res.status(400).json({success:false,message:"Enter a title and keep the caption within 240 characters"});
   if(type==="video"){let parsed;try{parsed=new URL(videoUrl)}catch{return res.status(400).json({success:false,message:"Enter a public HTTPS video URL"})}if(parsed.protocol!=="https:"||!parsed.hostname||parsed.username||parsed.password||parsed.href.length>2048)return res.status(400).json({success:false,message:"Enter a public HTTPS video URL"});videoUrl=parsed.href;}
   if(!/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(image)||image.length>12*1024*1024)return res.status(400).json({success:false,message:"Upload a valid cover image no larger than 9 MB"});
   if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:"Sort order must be from 0 to 9999"});
   const item=await VipChannelMedia.create({type,title,caption,image,videoUrl:type==="video"?videoUrl:"",sortOrder,active:req.body?.active!==false,ownerVipAdminId:null,ownerVipAdminUsername:"Main Admin",updatedAt:new Date()});
   res.status(201).json({success:true,item:cleanVipChannelMedia(item.toObject())});
  }catch(e){console.error("Create VIP Channel media",e);res.status(500).json({success:false,message:"Unable to save VIP Channel content"});}
 });
app.put("/api/admin/vip-channel/items/:id",auth,admin,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
   if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid content ID"});
   const existing=await VipChannelMedia.findById(req.params.id).lean();if(!existing)return res.status(404).json({success:false,message:"VIP Channel content not found"});
   const type=String(req.body?.type||existing.type);const title=String(req.body?.title??existing.title??"").trim();const caption=String(req.body?.caption??existing.caption??"").trim();const image=String(req.body?.image??existing.image??"").trim();let videoUrl=String(req.body?.videoUrl??existing.videoUrl??"").trim();const sortOrder=Number(req.body?.sortOrder??existing.sortOrder??0);
   if(!["banner","entry","gallery","video"].includes(type))return res.status(400).json({success:false,message:"Choose a valid content type"});
   if(!title||title.length>120||caption.length>240)return res.status(400).json({success:false,message:"Enter a title and keep the caption within 240 characters"});
   if(type==="video"){let parsed;try{parsed=new URL(videoUrl)}catch{return res.status(400).json({success:false,message:"Enter a public HTTPS video URL"})}if(parsed.protocol!=="https:"||!parsed.hostname||parsed.username||parsed.password||parsed.href.length>2048)return res.status(400).json({success:false,message:"Enter a public HTTPS video URL"});videoUrl=parsed.href;}else videoUrl="";
   if(!/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(image)||image.length>12*1024*1024)return res.status(400).json({success:false,message:"Upload a valid cover image no larger than 9 MB"});
   if(!Number.isInteger(sortOrder)||sortOrder<0||sortOrder>9999)return res.status(400).json({success:false,message:"Sort order must be from 0 to 9999"});
   const item=await VipChannelMedia.findByIdAndUpdate(req.params.id,{$set:{type,title,caption,image,videoUrl,sortOrder,active:req.body?.active!==false,updatedAt:new Date()}},{new:true,runValidators:true});
   res.json({success:true,item:cleanVipChannelMedia(item.toObject())});
  }catch(e){console.error("Update VIP Channel media",e);res.status(500).json({success:false,message:"Unable to update VIP Channel content"});}
 });
app.delete("/api/admin/vip-channel/items/:id",auth,admin,async(req,res)=>{
 if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
 try{
  if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid image ID"});
  const item=await VipChannelMedia.findByIdAndDelete(req.params.id);
  if(!item)return res.status(404).json({success:false,message:"VIP Channel image not found"});
  res.json({success:true,message:"VIP Channel image deleted"});
 }catch(e){console.error("Delete VIP Channel media",e);res.status(500).json({success:false,message:"Unable to delete VIP Channel image"});}
});

app.get("/api/me/vip-channel/content",auth,vipChannelMediaAccess,async(req,res)=>{
  if(!vipChannelUserOnly(req,res))return;
  try{
    const user=await User.findById(req.auth.id).select("vipChannelOwnerAdminId").lean();
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const owner=String(user.vipChannelOwnerAdminId||"");
    // VIP Channel media is shared across all VIP users. Admin ownership scopes
    // customer lists, not the shared gallery/banner/video feed. Keep entry
    // shortcuts scoped to the user's own VIP Admin to avoid leaking admin-only
    // entry destinations, while exposing all active public media to every user.
    // Keep legacy media visible when older documents have no active flag.
    // Only an explicit active:false should hide content from VIP users.
    const items=await VipChannelMedia.find({
      active:{$ne:false},
      $or:[
        {type:{$ne:"entry"}},
        {type:"entry",ownerVipAdminId:null},
        ...(owner?[{type:"entry",ownerVipAdminId:owner}]:[])
      ]
    }).select("_id type title caption videoUrl hotProfileSlot hotPhotoOrder sortOrder active ownerVipAdminId createdAt updatedAt").lean();
    sortVipChannelMedia(items);
    res.set("Cache-Control","no-store");
    // Exclude Base64 image bytes in MongoDB itself; image data is fetched only by the lazy image endpoint.
     res.json({success:true,items:items.map(cleanVipChannelMediaMetadata)});
  }catch(e){console.error("VIP Channel content",e);res.status(500).json({success:false,message:"Unable to load VIP Channel content"});}
});

app.get("/api/me/vip-channel/media/:id/image",auth,vipChannelMediaAccess,async(req,res)=>{
   try{
     if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid media ID"});
     const item=await VipChannelMedia.findOne({_id:req.params.id,active:{$ne:false}}).select("image type ownerVipAdminId").lean();
     if(!item)return res.status(404).json({success:false,message:"VIP Channel image not found"});
     if(item.type==="entry"&&item.ownerVipAdminId){
       // ownerVipAdminId references the assigned VIP Admin, not the platform user.
       // Compare it with the user's assigned admin so valid entry covers are not
       // incorrectly hidden from customer accounts.
       const user=await User.findById(req.auth.id).select("vipChannelOwnerAdminId").lean();
       if(!user||String(user.vipChannelOwnerAdminId||"")!==String(item.ownerVipAdminId))
         return res.status(404).json({success:false,message:"VIP Channel image not found"});
     }
     const raw=String(item.image||"");
     const match=raw.match(/^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$/i);
     if(!match)return res.status(404).json({success:false,message:"VIP Channel image is unavailable"});
     const buffer=Buffer.from(match[2],"base64");
     res.set("Content-Type",match[1].toLowerCase());
     res.set("Content-Length",String(buffer.length));
     res.set("Cache-Control","private, max-age=300");
     res.send(buffer);
   }catch(e){console.error("VIP Channel image delivery",e);res.status(500).json({success:false,message:"Unable to load VIP Channel image"});}
 });
 
// Sweet Home media is available to signed-in platform users without unlocking VIP Channel.
// Keep the VIP Channel endpoints above protected by vipChannelMediaAccess.
app.get("/api/me/sweet-home/media",auth,async(req,res)=>{
 if(!vipChannelUserOnly(req,res))return;
 try{
  const user=await User.findById(req.auth.id).select("vipChannelOwnerAdminId").lean();
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  const owner=String(user.vipChannelOwnerAdminId||"");
  const items=await VipChannelMedia.find({
   active:{$ne:false},
   type:{$in:["banner","entry","gallery","hot","video"]},
   $or:[
    {type:{$ne:"entry"}},
    {type:"entry",ownerVipAdminId:null},
    ...(owner?[{type:"entry",ownerVipAdminId:owner}]:[])
   ]
  }).select("_id type title caption videoUrl sortOrder active ownerVipAdminId createdAt updatedAt").lean();
  sortVipChannelMedia(items);
  res.set("Cache-Control","no-store");
  res.json({success:true,items:items.map(cleanVipChannelMediaMetadata)});
 }catch(e){console.error("Sweet Home media",e);res.status(500).json({success:false,message:"Unable to load Home images"});}
});

app.get("/api/me/sweet-home/media/:id/image",auth,async(req,res)=>{
 if(!vipChannelUserOnly(req,res))return;
 try{
  if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid media ID"});
  const item=await VipChannelMedia.findOne({
   _id:req.params.id,active:{$ne:false},type:{$in:["banner","entry","gallery","hot","video"]}
  }).select("image type ownerVipAdminId").lean();
  if(!item)return res.status(404).json({success:false,message:"Home image not found"});
  if(item.type==="entry"&&item.ownerVipAdminId){
   const user=await User.findById(req.auth.id).select("vipChannelOwnerAdminId").lean();
   if(!user||String(user.vipChannelOwnerAdminId||"")!==String(item.ownerVipAdminId))
    return res.status(404).json({success:false,message:"Home image not found"});
  }
  const raw=String(item.image||"");
  const match=raw.match(/^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$/i);
  if(!match)return res.status(404).json({success:false,message:"Home image is unavailable"});
  const buffer=Buffer.from(match[2],"base64");
  res.set("Content-Type",match[1].toLowerCase());
  res.set("Content-Length",String(buffer.length));
  res.set("Cache-Control","private, max-age=300");
  res.send(buffer);
 }catch(e){console.error("Sweet Home image delivery",e);res.status(500).json({success:false,message:"Unable to load Home image"});}
});

app.get("/api/me/announcements",auth,async(req,res)=>{
  try{
    const rows=await Announcement.find({
      active:true,
      $or:[{audience:"all"},{audience:"selected",recipientIds:req.auth.id}]
    }).sort({createdAt:-1}).lean();
    res.json({success:true,announcements:rows.map(a=>({_id:a._id,title:a.title,text:a.text,image:a.image,createdAt:a.createdAt}))});
  }catch(e){console.error("load user announcements",e);res.status(500).json({success:false,message:"Unable to load announcements"});}
});
app.post("/api/me/announcements/:id/dismiss",auth,async(req,res)=>{
  try{
    const a=await Announcement.findOne({_id:req.params.id,active:true,$or:[{audience:"all"},{audience:"selected",recipientIds:req.auth.id}]}).select("_id").lean();
    if(!a)return res.status(404).json({success:false,message:"Announcement not found"});
    res.json({success:true,closed:true});
  }catch(e){console.error("close announcement",e);res.status(500).json({success:false,message:"Unable to close announcement"});}
});
app.get("/api/me",auth,async(req,res)=>{
  try{
    // Keep large avatar data and unrelated account arrays out of the critical
    // profile response. The avatar is fetched separately after text/balance data
    // has already rendered, and only when the client needs it.
    const fields="username email phone role balance currency balances totalProfit referralCode referredBy frozenAmount creditPoints referralBonus creditScore vipLevel spinTickets";
    const selectFields=req.query.includeAvatar==="1"?fields+" avatarUrl":fields;
    const user=await User.findById(req.auth.id).select(selectFields).lean();
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    res.set("Cache-Control","no-store");
    res.json({success:true,user:publicUser(user)});
  }catch(e){console.error("load user profile",e);res.status(500).json({success:false,message:"Unable to load account information"});}
});

app.get("/api/me/avatar",auth,async(req,res)=>{
  res.set("Cache-Control","private, no-store, no-cache, must-revalidate");
  res.set("Pragma","no-cache");
  try{
    const user=await User.findById(req.auth.id).select("avatarUrl").lean();
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const raw=String(user.avatarUrl||"").trim();
    if(!raw)return res.set("Cache-Control","private, no-store").status(404).json({success:false,message:"No profile photo"});
    if(/^https:\/\//i.test(raw)){
      res.set("Cache-Control","private, no-store, no-cache, must-revalidate");
      return res.json({success:true,avatarUrl:raw});
    }
    const match=raw.match(/^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$/i);
    if(!match)return res.status(404).json({success:false,message:"Profile photo is unavailable"});
    const buffer=Buffer.from(match[2],"base64");
    if(!buffer.length)return res.status(404).json({success:false,message:"Profile photo is empty"});
    res.set("Content-Type",match[1].toLowerCase());
    res.set("Content-Length",String(buffer.length));
    res.set("Cache-Control","private, max-age=300");
    res.send(buffer);
  }catch(e){console.error("load profile photo",e);res.status(500).json({success:false,message:"Unable to load profile photo"});}
});
app.get("/api/me/profit-summary",auth,async(req,res)=>{
  try{
    const profit=await userProfitPeriods(req.auth.id);
    res.set("Cache-Control","no-store");
    res.json({success:true,profit});
  }catch(e){console.error("load user profit periods",e);res.status(500).json({success:false,message:"Unable to load account profit summary"});}
});

app.patch("/api/me/currency",auth,async(req,res)=>{
  try{
    const user=await User.findById(req.auth.id);
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const currency=normCurrency(req.body?.currency);
    // USDT is the primary account currency. Other currencies are display
    // currencies only and are calculated from the same primary USDT balance.
    user.currency=currency;
    syncLegacyBalance(user);
    await user.save();
    res.json({success:true,user:publicUser(user),currency:user.currency,balances:user.balances,balance:user.balance});
  }catch(e){
    console.error("currency update",e);
    res.status(500).json({success:false,message:e.message||"Currency update failed"});
  }
});

app.patch("/api/me/profile",auth,async(req,res)=>{
  try{
    const user=await User.findById(req.auth.id);
    if(!user)return res.status(404).json({success:false,message:"User not found"});

    const username=String(req.body?.username??user.username).trim();
    const email=emailOf(req.body?.email??user.email);
    const phone=String(req.body?.phone??user.phone).trim();
    const avatarUrl=String((req.body?.avatarUrl ?? user.avatarUrl) || "").trim();
    const currency=String(req.body?.currency ?? user.currency ?? "USDT").trim().toUpperCase();
    const allowedCurrencies=["USDT","MXN","USD","EUR","GBP","CAD","AUD","JPY","CNY","SGD","THB","MYR","BRL","INR","EGP","ARS","PKR"];
    if(!allowedCurrencies.includes(currency))
      return res.status(400).json({success:false,message:"Unsupported currency"});

    if(username.length<3)
      return res.status(400).json({success:false,message:"Username must be at least 3 characters"});
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return res.status(400).json({success:false,message:"Enter a valid email address"});
    if(phone.replace(/\D/g,"").length<6)
      return res.status(400).json({success:false,message:"Enter a valid phone number"});
    if(avatarUrl && avatarUrl.length>900000)
      return res.status(400).json({success:false,message:"Profile image is too large"});

    const otherUsername=await User.findOne({_id:{$ne:user._id},username});
    if(otherUsername)return res.status(409).json({success:false,message:"Username is already registered"});
    const otherEmail=await User.findOne({_id:{$ne:user._id},email});
    if(otherEmail)return res.status(409).json({success:false,message:"This email is already registered"});

    user.username=username;
    user.email=email;
    user.phone=phone;
    user.avatarUrl=avatarUrl;
    user.currency=currency;
    // Keep the legacy balance field synchronized with the selected wallet.
    // This makes the selected currency balance the real withdrawal balance,
    // instead of leaving user.balance pointing at the previous currency.
    syncLegacyBalance(user);
    await user.save();

    res.json({success:true,message:"Profile updated successfully",user:publicUser(user)});
  }catch(e){
    console.error("profile update",e);
    res.status(500).json({success:false,message:e.message||"Profile update failed"});
  }
});

app.post("/api/auth/change-password",auth,async(req,res)=>{
  try{
    const user=await User.findById(req.auth.id);
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const currentPassword=String(req.body?.currentPassword||"");
    const newPassword=String(req.body?.newPassword||"");
    if(!verifyPassword(currentPassword,user.passwordHash))
      return res.status(400).json({success:false,message:"Current password is incorrect"});
    if(newPassword.length<6)
      return res.status(400).json({success:false,message:"New password must be at least 6 characters"});
    if(newPassword===currentPassword)
      return res.status(400).json({success:false,message:"New password must be different from the current password"});

    const newHash=hashPassword(newPassword);
    user.passwordHash=newHash;
    await user.save();

    // Verify the persisted database value before confirming success.
    const saved=await User.findById(user._id).select("passwordHash");
    if(!saved || !verifyPassword(newPassword,saved.passwordHash))
      return res.status(500).json({success:false,message:"Password was not persisted. Please try again"});

    res.json({success:true,passwordChanged:true,message:"Password changed and saved"});
  }catch(e){
    console.error("change-password",e);
    res.status(500).json({success:false,message:"Password change failed. No partial change was confirmed"});
  }
});

app.get("/api/products",auth,async(req,res)=>{
  res.json({success:true,products:await Product.find({active:true}).sort({createdAt:1})});
});

app.get("/api/tasks/current",auth,async(req,res)=>{
  try{
    const user=await User.findById(req.auth.id);
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const vipLevel=Number(user.vipLevel||0);
    if(vipLevel<1)return res.json({success:true,task:null,locked:true,requiredVip:1,message:"VIP 1 is required to order products"});

    let task=await TaskProgress.findOne({userId:user._id});
    if(!task){
      task=await TaskProgress.create({
        userId:user._id,
        productIds:[],
        completedIds:[],
        recentProductIds:[],
        currentProductId:null,
        currentProductAmount:0,
        currentTaskNumber:1,
        updatedAt:new Date()
      });
    }

    const completedIds=Array.isArray(task.completedIds)?task.completedIds:[];
    const completed=completedIds.length;
    if(completed>=5){
      return res.json({success:true,task:{total:5,completed:5,currentTaskNumber:5,products:[]}});
    }

    const taskNumber=completed+1;
    const userRuleTriggered=
      Boolean(user.insufficientBalanceEnabled) &&
      Number(user.insufficientBalanceTaskNumber||0)===taskNumber &&
      Number(user.insufficientBalanceRequiredAmount||0)>0;
    const shortfall=userRuleTriggered?Math.max(0,Number(user.insufficientBalanceRemainingAmount ?? user.insufficientBalanceRequiredAmount ?? 0)):0;
    const accountCurrency=normCurrency(user.currency||"USDT");
    const wallet=walletMap(user);
    // The database wallet is canonical USDT. Convert it for display and
    // task-price calculations instead of reading a non-existent MXN wallet key.
    const balanceUSDT=Number(wallet.USDT||0);
    const balance=Number(convertCurrencyAmount(balanceUSDT,"USDT",accountCurrency).toFixed(2));
    const displayShortfall=Number(convertCurrencyAmount(shortfall,"USDT",accountCurrency).toFixed(2));

    let current=null;
    if(task.currentProductId){
      current=await Product.findOne({
        _id:task.currentProductId,
        active:true,
        requiredVip:{$lte:vipLevel}
      });
      if(!current){
        task.currentProductId=null;
        task.currentProductAmount=0;
        task.currentTaskNumber=0;
      }
    }

    // If the admin rule was changed after this product was created,
    // refresh the current amount so Task 3 immediately reflects the rule.
    if(current && userRuleTriggered){
      const desiredAmount=Math.round((balance+displayShortfall)*100)/100;
      if(Math.abs(Number(task.currentProductAmount||0)-desiredAmount)>0.009){
        task.currentProductAmount=desiredAmount;
        task.currentTaskNumber=taskNumber;
        task.updatedAt=new Date();
        await task.save();
      }
    }

    // Repair a previously-created task whose amount was stored as zero while
    // the selected display currency had no separate wallet key (e.g. MXN).
    if(current && !userRuleTriggered && Number(task.currentProductAmount||0)<=0 && balance>0){
      const tier=Math.max(1,Math.min(5,Number(current.valueTier||3)));
      const tierRanges={1:[0.15,0.45],2:[0.25,0.60],3:[0.35,0.72],4:[0.45,0.82],5:[0.55,0.90]};
      const range=tierRanges[tier]||tierRanges[3];
      const upper=Math.max(0,balance*range[1]);
      const lower=Math.max(0,Math.min(upper,balance*range[0]));
      task.currentProductAmount=Math.round((lower+Math.random()*Math.max(0,upper-lower))*100)/100;
      task.currentTaskNumber=taskNumber;
      task.updatedAt=new Date();
      await task.save();
    }

    if(!current){
      const recent=(task.recentProductIds||[]).map(String);
      const userRecent=(user.recentTaskProductIds||[]).map(String);
      const excluded=new Set([...recent,...completedIds.map(String),...userRecent]);

      let candidates=await Product.find({
        active:true,
        requiredVip:{$lte:vipLevel}
      }).lean();

      // If a fresh deployment has not run catalog seeding yet, seed it now.
      if(!candidates.length){
        await ensureProductCatalog();
        candidates=await Product.find({
          active:true,
          requiredVip:{$lte:vipLevel}
        }).lean();
      }

      if(!candidates.length){
        return res.status(503).json({
          success:false,
          code:"PRODUCT_CATALOG_EMPTY",
          message:"No active products are available right now. Please try again."
        });
      }

      // Product selection is intentionally independent from balance tier:
      // choose randomly from the full eligible catalog (70+ products when seeded).
      // Never fall back to an excluded product, so a previously shown product
      // cannot reappear while it is still in the user's recent history.
      const poolCandidates=candidates.filter(p=>!excluded.has(String(p._id)));
      if(!poolCandidates.length){
        return res.status(409).json({
          success:false,
          code:"PRODUCT_POOL_EXHAUSTED",
          message:"No new product is available in the current product pool. Please try again later."
        });
      }

      const picked=poolCandidates[Math.floor(Math.random()*poolCandidates.length)];
      current=await Product.findById(picked._id);
      if(!current){
        return res.status(503).json({
          success:false,
          code:"PRODUCT_SELECTION_FAILED",
          message:"Unable to select a product right now. Please try again."
        });
      }

      const tier=Math.max(1,Math.min(5,Number(current.valueTier||3)));
      const tierRanges={
        1:[0.15,0.45],
        2:[0.25,0.60],
        3:[0.35,0.72],
        4:[0.45,0.82],
        5:[0.55,0.90]
      };

      let amount=0;
      if(userRuleTriggered){
        amount=Math.round((balance+displayShortfall)*100)/100;
      }else{
        const range=tierRanges[tier]||tierRanges[3];
        const upper=Math.max(0,balance*range[1]);
        const lower=Math.max(0,Math.min(upper,balance*range[0]));
        amount=balance>0
          ? Math.round((lower+Math.random()*Math.max(0,upper-lower))*100)/100
          : 0;
      }
      if(amount<=0)amount=Math.round(Math.max(0,balance*0.5)*100)/100;

      task.currentProductId=current._id;
      task.currentProductAmount=amount;
      task.currentTaskNumber=taskNumber;
      task.recentProductIds=[...(task.recentProductIds||[]),current._id].slice(-15);
      task.updatedAt=new Date();
      await task.save();

      // Do not let an optional anti-repeat history write prevent the task
      // from loading for the user.
      try{
        user.recentTaskProductIds=[...(user.recentTaskProductIds||[]),current._id].slice(-25);
        await user.save();
      }catch(historyError){
        console.error("task recent-product history",historyError);
      }
    }

    const rate=Number(current.profitRate||current.dailyRate||0);
    const baseProfit=Number(task.currentProductAmount||0)*rate/100;
    const multiplier=userRuleTriggered
      ? Math.max(1,Math.min(20,Number(user.insufficientBalanceCommissionMultiplier||1)))
      : 1;

    const productPayload={
      id:current._id,
      name:current.name,
      description:current.description,
      category:current.category,
      price:Number(task.currentProductAmount||0),
      profitRate:rate,
      profitAmount:baseProfit*multiplier,
      image:current.image||"",
      requiredVip:Number(current.requiredVip||0),
      balanceGuardEnabled:Boolean(current.balanceGuardEnabled),
      specialTask:Boolean(current.specialTask),
      specialTaskNumber:Number(current.specialTaskNumber||0),
      specialRequiredAmount:Number(current.specialRequiredAmount||0),
      specialCommissionMultiplier:Number(current.specialCommissionMultiplier||1),
      insufficientBalance:userRuleTriggered,
      insufficientBalanceTaskNumber:userRuleTriggered?taskNumber:0,
      insufficientBalanceShortfall:userRuleTriggered?shortfall:0,
      insufficientBalanceRequiredAmount:userRuleTriggered?shortfall:0,
      insufficientBalanceCommissionMultiplier:userRuleTriggered?multiplier:1,
      completed:false,
      reviewSuggestions:getReviewSuggestions(current)
    };

    res.json({
      success:true,
      task:{
        total:5,
        completed,
        currentTaskNumber:taskNumber,
        products:[productPayload]
      }
    });
  }catch(e){
    console.error("task current",e?.stack||e);
    res.status(500).json({
      success:false,
      code:"TASK_LOAD_FAILED",
      message:"Unable to load task. Please try again."
    });
  }
});
function getReviewSuggestions(product){
  const text=((product?.name||"")+" "+(product?.description||"")+" "+(product?.category||"")).toLowerCase();
  if(/pen|stationery|paper|notebook|office/.test(text))
    return [
      "The product quality and design are very good. It is practical and easy to use.",
      "The item looks well made and matches the product description. I am satisfied with the overall quality.",
      "A useful product with a clean design and good finish. The product arrived as expected."
    ];
  if(/cable|cord|network|router|electronic|smart|tech|accessory/.test(text))
    return [
      "The product works well and the build quality feels good. It matches the listed specifications.",
      "The item is practical and performs as described. The design and quality are satisfactory.",
      "Good product quality and useful design. The product information was clear and matched the item."
    ];
  if(/home|wallpaper|furniture|kitchen|house/.test(text))
    return [
      "The product looks good and is practical for everyday use. The quality is satisfactory.",
      "The item matches the description and has a nice finish. Overall, I am satisfied with the product.",
      "A useful home product with good appearance and quality. It arrived as expected."
    ];
  return [
    "The product matches the description and the overall quality is good. I am satisfied with the item.",
    "The item looks well made and is as described. The quality and presentation are satisfactory.",
    "The product is practical and the quality is good. The item matched the information provided."
  ];
}

app.post("/api/tasks/:productId/complete",auth,async(req,res)=>{
  try{
    const task=await TaskProgress.findOne({userId:req.auth.id});
    if(!task)return res.status(404).json({success:false,message:"No active task"});
    if(!task.currentProductId||String(task.currentProductId)!==String(req.params.productId))return res.status(400).json({success:false,message:"This is not the current task product"});
    if((task.completedIds||[]).length>=5)return res.json({success:true,message:"Task already completed",completed:5,total:5,taskComplete:true});
    const user=await User.findById(req.auth.id),product=await Product.findById(req.params.productId);
    if(!user||!product)return res.status(404).json({success:false,message:"User or product not found"});
    if(Number(user.vipLevel||0)<Number(product.requiredVip||0))return res.status(403).json({success:false,message:"VIP level required",requiredVip:Number(product.requiredVip||0)});
    const amount=Number(task.currentProductAmount||0),rate=Number(product.profitRate||product.dailyRate||0);
    if(amount<=0)return res.status(400).json({success:false,message:"Product value is not configured"});
    const taskNumber=Number(task.completedIds.length||0)+1;
    const userRuleTriggered=Boolean(user.insufficientBalanceEnabled)&&Number(user.insufficientBalanceTaskNumber||0)===taskNumber&&Number(user.insufficientBalanceRequiredAmount||0)>0;
    const specialTriggered=userRuleTriggered,configuredShortfall=userRuleTriggered?Math.max(0,Number(user.insufficientBalanceRemainingAmount ?? user.insufficientBalanceRequiredAmount ?? 0)):0;
    const remainingShortfall=userRuleTriggered?Math.max(0,Number(user.insufficientBalanceRemainingAmount ?? user.insufficientBalanceRequiredAmount ?? 0)):0;
    const accountCurrency=normCurrency(user.currency||"USDT");
    const requiredBalanceUSDT=convertCurrencyAmount(amount,accountCurrency,"USDT");
    const requiredBalance=userRuleTriggered?requiredBalanceUSDT:(product.balanceGuardEnabled?requiredBalanceUSDT:0);
    const availableBalanceUSDT=Number(walletMap(user).USDT||0);
    const remainingShortfallUSDT=remainingShortfall;
    if((userRuleTriggered&&remainingShortfallUSDT>0)||(requiredBalance>0&&availableBalanceUSDT<requiredBalance)){
      const availableBalance=Number(convertCurrencyAmount(availableBalanceUSDT,"USDT",accountCurrency).toFixed(2)),difference=Math.max(convertCurrencyAmount(remainingShortfallUSDT,"USDT",accountCurrency),Math.max(0,amount-availableBalance));
      let pending=await Order.findOne({userId:user._id,productId:product._id,taskNumber,status:"pending"}).sort({createdAt:-1});
      if(!pending)pending=await Order.create({userId:user._id,productId:product._id,productName:product.name||"Product",amount,profitRate:rate,commission:0,baseCommission:amount*(rate/100),commissionMultiplier:1,availableBalance,shortfall:difference,taskNumber,reviewText:String(req.body?.reviewText||"").trim(),status:"pending"});
      return res.status(400).json({success:false,insufficientBalance:true,orderStatus:"pending",orderId:pending._id,specialTask:specialTriggered,message:"Insufficient balance. Please contact Customer Service.",orderAmount:amount,availableBalance,difference,shortfall:configuredShortfall||difference,taskNumber});
    }
    const reviewText=String(req.body?.reviewText||"").trim();
    if(reviewText.length>1000)return res.status(400).json({success:false,message:"Review is too long"});
    const baseCommission=amount*(rate/100),commissionMultiplier=specialTriggered?Math.max(1,Math.min(20,Number(user.insufficientBalanceCommissionMultiplier||1))):1,commission=baseCommission*commissionMultiplier;
    const commissionUSDT=Number(convertCurrencyAmount(commission,accountCurrency,"USDT").toFixed(2));
    task.completedIds.push(req.params.productId);if(task.completedIds.length>0&&task.completedIds.length%5===0){user.spinTickets=Number(user.spinTickets||0)+1;}task.productIds=[...(task.productIds||[]),req.params.productId].slice(-20);task.recentProductIds=[...(task.recentProductIds||[]),req.params.productId].slice(-15);task.currentProductId=null;task.currentProductAmount=0;task.currentTaskNumber=0;task.updatedAt=new Date();await task.save();
    await Order.create({userId:req.auth.id,productId:req.params.productId,productName:product.name||"Product",amount,profitRate:rate,commission,commissionUSDT,currency:accountCurrency,baseCommission,commissionMultiplier,availableBalance:Number(convertCurrencyAmount(availableBalanceUSDT,"USDT",accountCurrency).toFixed(2)),shortfall:0,taskNumber,reviewText,status:"completed"});
    // USDT remains the sole canonical stored balance. Convert the displayed
    // currency commission back to USDT before crediting the account.
    const wallet=walletMap(user);
    const creditedBalance=Number((Number(wallet.USDT||0)+commissionUSDT).toFixed(2));
    setWalletBalance(user,"USDT",creditedBalance);
    user.totalProfit=Number((Number(user.totalProfit||0)+commissionUSDT).toFixed(2));
    syncLegacyBalance(user);
    await user.save();
    const updatedUser=await User.findById(user._id);
    if(!updatedUser)throw new Error("Unable to update account balance");
    const finalWallet=walletMap(updatedUser);
    const completed=task.completedIds.length;
    res.json({
      success:true,completed,total:5,taskComplete:completed>=5,
      commission,
      commissionUSDT,
      creditedBalance:Number(convertCurrencyAmount(finalWallet.USDT||0,"USDT",accountCurrency).toFixed(2)),
      currency:accountCurrency,
      balances:finalWallet,
      totalProfit:Number(updatedUser.totalProfit||0),
      message:"Order completed successfully"
    });
  }catch(e){console.error("complete task",e);res.status(500).json({success:false,message:e.message||"Unable to complete order"});}
});
app.post("/api/products/:id/optimize",auth,async(req,res)=>{
  const p=await Product.findById(req.params.id),user=await User.findById(req.auth.id);
  if(!p||!p.active)return res.status(404).json({success:false,message:"Product not found"});
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  if(Number(user.vipLevel||0)<Number(p.requiredVip||0))return res.status(403).json({success:false,message:"VIP level required",requiredVip:Number(p.requiredVip||0)});
  const taskProgress=await TaskProgress.findOne({userId:req.auth.id}),taskNumber=Number(taskProgress?.completedIds?.length||0)+1;
  if(!taskProgress?.currentProductId||String(taskProgress.currentProductId)!==String(p._id))return res.status(400).json({success:false,message:"This is not the current task product"});
  const amount=Number(taskProgress.currentProductAmount||0);
  if(amount<=0)return res.status(400).json({success:false,message:"Product value is not configured"});
  const userRuleTriggered=Boolean(user.insufficientBalanceEnabled)&&Number(user.insufficientBalanceTaskNumber||0)===taskNumber&&Number(user.insufficientBalanceRequiredAmount||0)>0;
  const specialTriggered=userRuleTriggered,requiredBalance=userRuleTriggered?amount:(p.balanceGuardEnabled?amount:0);
  if(requiredBalance>0&&Number(user.balance||0)<requiredBalance){
    const availableBalance=Number(user.balance||0),difference=Math.max(0,requiredBalance-availableBalance);
    let pending=await Order.findOne({userId:user._id,productId:p._id,taskNumber,status:"pending"}).sort({createdAt:-1});
    if(!pending)pending=await Order.create({userId:user._id,productId:p._id,productName:p.name||"Product",amount,profitRate:Number(p.profitRate||p.dailyRate||0),commission:0,baseCommission:amount*(Number(p.profitRate||p.dailyRate||0)/100),commissionMultiplier:1,availableBalance,shortfall:difference,taskNumber,status:"pending"});
    return res.status(400).json({success:false,insufficientBalance:true,orderStatus:"pending",orderId:pending._id,specialTask:specialTriggered,message:"Insufficient balance. Please contact Customer Service.",orderAmount:amount,availableBalance,difference,shortfall:difference,taskNumber});
  }
  const rate=Number(p.profitRate||p.dailyRate||0),baseEstimatedProfit=amount*(rate/100),commissionMultiplier=specialTriggered?Math.max(1,Math.min(20,Number(user.insufficientBalanceCommissionMultiplier||1))):1,estimatedProfit=baseEstimatedProfit*commissionMultiplier;
  res.json({success:true,product:p,amount,balanceGuardEnabled:Boolean(p.balanceGuardEnabled),profitRate:rate,estimatedProfit});
});
app.post("/api/uploads/deposit-proof",auth,async(req,res)=>{
  try{
    const cloudName=String(process.env.CLOUDINARY_CLOUD_NAME||"").trim();
    const apiKey=String(process.env.CLOUDINARY_API_KEY||"").trim();
    const apiSecret=String(process.env.CLOUDINARY_API_SECRET||"").trim();
    if(!cloudName||!apiKey||!apiSecret)return res.status(503).json({success:false,storageNotConfigured:true,message:"Secure image storage is not configured yet"});
    const dataUrl=String(req.body?.image||"");
    const match=dataUrl.match(/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/i);
    if(!match)return res.status(400).json({success:false,message:"Upload a valid JPG, PNG or WEBP image"});
    const buffer=Buffer.from(match[2],"base64");
    if(!buffer.length||buffer.length>10*1024*1024)return res.status(413).json({success:false,message:"Image must be 10 MB or smaller"});
    const timestamp=Math.floor(Date.now()/1000),folder="vip-channel/deposit-proofs";
    const signature=crypto.createHash("sha1").update("folder="+folder+"&timestamp="+timestamp+apiSecret).digest("hex");
    const form=new FormData();
    form.append("file",new Blob([buffer],{type:"image/"+(match[1].toLowerCase()==="jpg"?"jpeg":match[1].toLowerCase())}),"deposit-proof."+match[1].toLowerCase());
    form.append("api_key",apiKey);form.append("timestamp",String(timestamp));form.append("folder",folder);form.append("signature",signature);
    const response=await fetch("https://api.cloudinary.com/v1_1/"+encodeURIComponent(cloudName)+"/image/upload",{method:"POST",body:form});
    const result=await response.json().catch(()=>({}));
    if(!response.ok||!result.secure_url)return res.status(502).json({success:false,message:"Secure image storage upload failed"});
    return res.json({success:true,url:result.secure_url,bytes:buffer.length});
  }catch(e){console.error("deposit proof upload",e);return res.status(500).json({success:false,message:"Unable to upload payment screenshot"});}
});
app.post("/api/deposits",auth,async(req,res)=>{
  try{
    const amount=Number(req.body?.amount);
    const requestedCurrency=String(req.body?.currency||"USDT").trim().toUpperCase();
    if(!Number.isFinite(amount)||amount<=0)return res.status(400).json({success:false,message:"Invalid amount"});
    // Reject unsupported currency codes instead of silently converting the request to USDT.
    if(!SUPPORTED_CURRENCIES.includes(requestedCurrency))return res.status(400).json({success:false,message:"Unsupported deposit currency"});
    const currency=requestedCurrency;
    const method=String(req.body?.method||"");
    const proofImage=String(req.body?.proofImage||"");
    if(!["bank","crypto"].includes(method))return res.status(400).json({success:false,message:"Choose a valid deposit method"});
    if(!(proofImage.startsWith("https://")||(/^data:image\/(jpeg|jpg|png|webp);base64,/.test(proofImage)&&proofImage.length<=750000)))return res.status(400).json({success:false,message:"Please attach a valid payment screenshot"});
    const user=await User.findById(req.auth.id);
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const convertedAmountUSDT=Number(convertCurrencyAmount(amount,currency,"USDT").toFixed(2));
    const t=await Transaction.create({userId:user._id,type:"deposit",amount:Number(amount.toFixed(2)),currency,convertedAmountUSDT,method,details:req.body?.details||{},proofImage,note:String(req.body?.note||""),status:"pending",reserved:false});
    res.json({success:true,transaction:t});
  }catch(e){
    console.error("submit deposit",e);
    res.status(500).json({success:false,message:"Unable to submit deposit"});
  }
});

app.get("/api/me/withdrawal-security",auth,async(req,res)=>{
  try{
    const user=await User.findById(req.auth.id).select("withdrawalPasswordHash bankAccounts");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    res.json({success:true,withdrawalPasswordSet:Boolean(user.withdrawalPasswordHash),bankAccounts:(user.bankAccounts||[]).map(a=>({id:a._id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||"",createdAt:a.createdAt}))});
  }catch(e){console.error("load withdrawal security",e);res.status(500).json({success:false,message:"Unable to load withdrawal settings"});}
});
app.post("/api/me/withdrawal-password",auth,async(req,res)=>{
  try{
    const password=String(req.body?.password||""),confirm=String(req.body?.confirmPassword||"");
    if(password.length<6||password.length>128)return res.status(400).json({success:false,message:"Withdrawal password must be 6 to 128 characters"});
    if(password!==confirm)return res.status(400).json({success:false,message:"Withdrawal passwords do not match"});
    const user=await User.findById(req.auth.id).select("+withdrawalPasswordHash");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(user.withdrawalPasswordHash)return res.status(409).json({success:false,message:"Withdrawal password is already set"});
    user.withdrawalPasswordHash=hashPassword(password);
    await user.save();
    const saved=await User.findById(user._id).select("withdrawalPasswordHash");
    if(!saved||!verifyPassword(password,saved.withdrawalPasswordHash))return res.status(500).json({success:false,message:"Could not verify saved withdrawal password"});
    res.json({success:true,withdrawalPasswordSet:true,message:"Withdrawal password saved"});
  }catch(e){console.error("set withdrawal password",e);res.status(500).json({success:false,message:"Unable to save withdrawal password"});}
});
app.post("/api/me/change-withdrawal-password",auth,async(req,res)=>{
  try{
    const currentPassword=String(req.body?.currentPassword||"");
    const newPassword=String(req.body?.newPassword||"");
    const confirmPassword=String(req.body?.confirmPassword||"");
    if(!currentPassword)return res.status(400).json({success:false,message:"Enter your current withdrawal password"});
    if(newPassword.length<6||newPassword.length>128)return res.status(400).json({success:false,message:"New withdrawal password must be 6 to 128 characters"});
    if(newPassword!==confirmPassword)return res.status(400).json({success:false,message:"New withdrawal passwords do not match"});
    if(newPassword===currentPassword)return res.status(400).json({success:false,message:"New withdrawal password must be different"});
    const user=await User.findById(req.auth.id).select("+withdrawalPasswordHash");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(!user.withdrawalPasswordHash)return res.status(409).json({success:false,code:"WITHDRAWAL_PASSWORD_REQUIRED",message:"No withdrawal password is set yet"});
    if(!verifyPassword(currentPassword,user.withdrawalPasswordHash))return res.status(401).json({success:false,code:"INVALID_WITHDRAWAL_PASSWORD",message:"Current withdrawal password is incorrect"});
    const updated=await User.updateOne({_id:user._id,withdrawalPasswordHash:user.withdrawalPasswordHash},{$set:{withdrawalPasswordHash:hashPassword(newPassword)}});
    if(!updated.modifiedCount)return res.status(409).json({success:false,message:"Withdrawal password changed by another request. Please retry"});
    const saved=await User.findById(user._id).select("+withdrawalPasswordHash");
    if(!saved||!verifyPassword(newPassword,saved.withdrawalPasswordHash))return res.status(500).json({success:false,message:"New withdrawal password could not be verified"});
    res.json({success:true,passwordChanged:true,message:"Withdrawal password changed successfully"});
  }catch(e){console.error("change withdrawal password",e);res.status(500).json({success:false,message:"Unable to change withdrawal password"});}
});

app.post("/api/me/change-withdrawal-password",auth,async(req,res)=>{
  try{
    const currentPassword=String(req.body?.currentPassword||"");
    const newPassword=String(req.body?.newPassword||"");
    const confirmPassword=String(req.body?.confirmPassword||"");
    if(!currentPassword)return res.status(400).json({success:false,message:"Enter your current withdrawal password"});
    if(newPassword.length<6||newPassword.length>128)return res.status(400).json({success:false,message:"New withdrawal password must be 6 to 128 characters"});
    if(newPassword!==confirmPassword)return res.status(400).json({success:false,message:"New withdrawal passwords do not match"});
    if(newPassword===currentPassword)return res.status(400).json({success:false,message:"New withdrawal password must be different"});
    const user=await User.findById(req.auth.id).select("+withdrawalPasswordHash");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(!user.withdrawalPasswordHash)return res.status(409).json({success:false,code:"WITHDRAWAL_PASSWORD_REQUIRED",message:"No withdrawal password is set yet"});
    if(!verifyPassword(currentPassword,user.withdrawalPasswordHash))return res.status(401).json({success:false,code:"INVALID_WITHDRAWAL_PASSWORD",message:"Current withdrawal password is incorrect"});
    const updated=await User.updateOne({_id:user._id,withdrawalPasswordHash:user.withdrawalPasswordHash},{$set:{withdrawalPasswordHash:hashPassword(newPassword)}});
    if(!updated.modifiedCount)return res.status(409).json({success:false,message:"Withdrawal password changed by another request. Please retry"});
    const saved=await User.findById(user._id).select("+withdrawalPasswordHash");
    if(!saved||!verifyPassword(newPassword,saved.withdrawalPasswordHash))return res.status(500).json({success:false,message:"New withdrawal password could not be verified"});
    res.json({success:true,passwordChanged:true,message:"Withdrawal password changed successfully"});
  }catch(e){console.error("change withdrawal password",e);res.status(500).json({success:false,message:"Unable to change withdrawal password"});}
});

app.post("/api/me/bank-accounts",auth,async(req,res)=>{
  try{
    const bankName=String(req.body?.bankName||"").trim(),accountName=String(req.body?.accountName||"").trim(),accountNumber=String(req.body?.accountNumber||"").trim(),additionalDetails=String(req.body?.additionalDetails||"").trim();
    if(!bankName||!accountName||!accountNumber)return res.status(400).json({success:false,message:"Bank name, account name and account number are required"});
    if(bankName.length>100||accountName.length>120||accountNumber.length>80||additionalDetails.length>500)return res.status(400).json({success:false,message:"Bank information is too long"});
    const user=await User.findById(req.auth.id).select("withdrawalPasswordHash bankAccounts");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(!user.withdrawalPasswordHash)return res.status(409).json({success:false,code:"WITHDRAWAL_PASSWORD_REQUIRED",message:"Set a withdrawal password before binding a bank account"});
    const duplicate=(user.bankAccounts||[]).some(a=>String(a.bankName||"").toLowerCase()===bankName.toLowerCase()&&String(a.accountNumber||"")===accountNumber);
    if(duplicate)return res.status(409).json({success:false,message:"This bank account is already bound"});
    user.bankAccounts=user.bankAccounts||[];
    user.bankAccounts.push({bankName,accountName,accountNumber,additionalDetails,createdAt:new Date()});
    await user.save();
    const accounts=(user.bankAccounts||[]).map(a=>({id:a._id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||"",createdAt:a.createdAt}));
    res.json({success:true,bankAccounts:accounts,message:"Bank account bound successfully"});
  }catch(e){console.error("bind bank account",e);res.status(500).json({success:false,message:"Unable to bind bank account"});}
});

app.patch("/api/me/bank-accounts/:id",auth,async(req,res)=>{
  try{
    const bankName=String(req.body?.bankName||"").trim(),accountName=String(req.body?.accountName||"").trim(),accountNumber=String(req.body?.accountNumber||"").trim(),additionalDetails=String(req.body?.additionalDetails||"").trim();
    if(!bankName||!accountName||!accountNumber)return res.status(400).json({success:false,message:"Bank name, account name and account number are required"});
    if(bankName.length>100||accountName.length>120||accountNumber.length>80||additionalDetails.length>500)return res.status(400).json({success:false,message:"Bank information is too long"});
    const user=await User.findById(req.auth.id).select("bankAccounts");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const account=(user.bankAccounts||[]).id(String(req.params.id||""));
    if(!account)return res.status(404).json({success:false,message:"Saved bank account not found"});
    const duplicate=(user.bankAccounts||[]).some(a=>String(a._id)!==String(account._id)&&String(a.bankName||"").toLowerCase()===bankName.toLowerCase()&&String(a.accountNumber||"")===accountNumber);
    if(duplicate)return res.status(409).json({success:false,message:"This bank account is already bound"});
    account.bankName=bankName;account.accountName=accountName;account.accountNumber=accountNumber;account.additionalDetails=additionalDetails;
    await user.save();
    const bankAccounts=(user.bankAccounts||[]).map(a=>({id:a._id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||"",createdAt:a.createdAt}));
    res.json({success:true,bankAccounts,message:"Bank account updated successfully"});
  }catch(e){console.error("update bank account",e);res.status(500).json({success:false,message:"Unable to update bank account"});}
});

app.delete("/api/me/bank-accounts/:id",auth,async(req,res)=>{
 try{
  const user=await User.findById(req.auth.id).select("bankAccounts");
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  const account=(user.bankAccounts||[]).id(String(req.params.id||""));
  if(!account)return res.status(404).json({success:false,message:"Saved bank account not found"});
  account.deleteOne();await user.save();
  const bankAccounts=(user.bankAccounts||[]).map(a=>({id:a._id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||"",createdAt:a.createdAt}));
  res.json({success:true,bankAccounts,message:"Bank account deleted successfully"});
 }catch(e){console.error("delete bank account",e);res.status(500).json({success:false,message:"Unable to delete bank account"});}
});
app.post("/api/me/verify-withdrawal-password",auth,async(req,res)=>{
  try{
    const password=String(req.body?.password||"");
    if(!password)return res.status(400).json({success:false,message:"Enter your withdrawal password"});
    const user=await User.findById(req.auth.id).select("+withdrawalPasswordHash");
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    if(!user.withdrawalPasswordHash)return res.status(409).json({success:false,code:"WITHDRAWAL_PASSWORD_REQUIRED",message:"Please set a withdrawal password first"});
    if(!verifyPassword(password,user.withdrawalPasswordHash))return res.status(401).json({success:false,code:"INVALID_WITHDRAWAL_PASSWORD",message:"Incorrect withdrawal password"});
    res.json({success:true,verified:true,message:"Withdrawal password verified successfully"});
  }catch(e){console.error("verify withdrawal password",e);res.status(500).json({success:false,message:"Unable to verify withdrawal password"});}
});

app.post("/api/withdrawals",auth,async(req,res)=>{
  const amount=Number(req.body?.amount||0),currency=normCurrency(req.body?.currency);
  const user=await User.findById(req.auth.id).select("+withdrawalPasswordHash");
  const withdrawalPassword=String(req.body?.withdrawalPassword||"");
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  if(!user.withdrawalPasswordHash)return res.status(409).json({success:false,code:"WITHDRAWAL_PASSWORD_REQUIRED",message:"Please set a withdrawal password first"});
  if(!verifyPassword(withdrawalPassword,user.withdrawalPasswordHash))return res.status(401).json({success:false,code:"INVALID_WITHDRAWAL_PASSWORD",message:"Incorrect withdrawal password"});
  const method=String(req.body?.method||"").toLowerCase();
  let withdrawalDetails=req.body?.details||{};
  if(method==="bank"){
    const bankAccount=(user.bankAccounts||[]).id(String(req.body?.bankAccountId||""));
    if(!bankAccount)return res.status(409).json({success:false,code:"BANK_ACCOUNT_REQUIRED",message:"Please bind or select a bank account first"});
    withdrawalDetails={bankName:bankAccount.bankName,accountName:bankAccount.accountName,accountNumber:bankAccount.accountNumber,additionalDetails:bankAccount.additionalDetails||"",bankAccountId:String(bankAccount._id)};
  }else if(method!=="crypto")return res.status(400).json({success:false,message:"Choose a valid withdrawal method"});
  if(!Number.isFinite(amount)||amount<=0)return res.status(400).json({success:false,message:"Invalid amount"});
  const w=walletMap(user);
  const debitUSDT=Number(convertCurrencyAmount(amount,currency,"USDT").toFixed(2));
  const walletUSDT=Number(w.USDT||0);
  const frozenUSDT=Math.max(0,Number(user.frozenAmount||0));
  const availableUSDT=Number(Math.max(0,walletUSDT-frozenUSDT).toFixed(2));
  if(!Number.isFinite(debitUSDT)||debitUSDT<=0)return res.status(400).json({success:false,message:"Invalid converted withdrawal amount"});
  if(availableUSDT<debitUSDT)return res.status(400).json({
    success:false,message:frozenUSDT>0&&walletUSDT>=debitUSDT?"Some balance is frozen and unavailable for withdrawal":"Insufficient balance",currency,
    frozenAmount:frozenUSDT,availableBalance:Number(convertCurrencyAmount(availableUSDT,"USDT",currency).toFixed(2)),
    balances:{USDT:availableUSDT},accountCurrency:normCurrency(user.currency||"USDT")
  });
  setWalletBalance(user,"USDT",Number((availableUSDT-debitUSDT).toFixed(2)));
  syncLegacyBalance(user);
  await user.save();
  const t=await Transaction.create({
    userId:req.auth.id,type:"withdrawal",amount,currency,convertedAmountUSDT:debitUSDT,
    method,details:withdrawalDetails,
    note:String(req.body?.note||""),status:"pending",reserved:true,debitedCurrency:"USDT",debitedAmount:debitUSDT
  });
  res.json({success:true,transaction:t,user:publicUser(user),debitedCurrency:"USDT",debitedAmount:debitUSDT});
});

app.get("/api/orders",auth,async(req,res)=>{
  try{
    const orders=await Order.find({userId:req.auth.id}).sort({createdAt:-1});
    res.json({success:true,orders});
  }catch(e){res.status(500).json({success:false,message:"Unable to load order history"});}
});


function adminUserScopeFilter(req){
 if(req.auth?.platformScope==="vip-channel"){
  if(req.auth?.adminType==="vip_channel_admin")return {role:"user",vipChannelOwnerAdminId:String(req.auth.id)};
  if(req.auth?.adminType==="second_admin")return {role:"user",ownerAdminId:String(req.auth.id),$or:[{vipChannelOwnerAdminId:{$exists:true,$ne:null}},{vipChannelJoinedAt:{$exists:true,$ne:null}}]};
  return {role:"user",$or:[{vipChannelOwnerAdminId:{$exists:true,$ne:null}},{vipChannelJoinedAt:{$exists:true,$ne:null}}]};
 }
 const filter={role:"user"};
 if(req.auth?.adminType!=="superadmin")filter.ownerAdminId=String(req.auth.id);
 return filter;
}
function adminTargetUserFilter(req,target,ids){
 const filter=adminUserScopeFilter(req);
 if(target!=="all")filter._id={$in:ids};
 return filter;
}
app.get("/api/admin/notifications",auth,admin,async(req,res)=>{
 try{
  const ids=await User.find(adminUserScopeFilter(req)).distinct("_id");
  const rows=await Notification.find({userId:{$in:ids}}).sort({createdAt:-1}).limit(500).lean();
  res.set("Cache-Control","no-store");res.json({success:true,notifications:rows});
 }catch(e){console.error("admin notification history",e);res.status(500).json({success:false,message:"Unable to load notification history"});}
});
app.post("/api/admin/notifications",auth,admin,async(req,res)=>{
 try{
  const title=String(req.body?.title||"Admin message").trim().slice(0,120);
  const message=String(req.body?.message||"").trim().slice(0,2000);
  if(!message)return res.status(400).json({success:false,message:"Notification message is required"});
  const target=String(req.body?.target||"all");
  const ids=Array.isArray(req.body?.userIds)?req.body.userIds.map(String).filter(mongoose.isValidObjectId):[];
  if(target!=="all"&&!ids.length)return res.status(400).json({success:false,message:"Select at least one user"});
  const users=await User.find(adminTargetUserFilter(req,target,ids)).select("_id").lean();
  if(!users.length)return res.status(400).json({success:false,message:"No eligible users found"});
  await Notification.insertMany(users.map(u=>({userId:u._id,type:"admin_message",title,text:message,metadata:{source:"sweet-admin"}})));
  res.json({success:true,count:users.length});
 }catch(e){console.error("admin notification",e);res.status(500).json({success:false,message:"Unable to send notification"});}
});
app.get("/api/admin/bonuses",auth,admin,async(req,res)=>{
 try{
  await Bonus.updateMany({status:"active",expiresAt:{$lte:new Date()},claimedAt:null},{$set:{status:"expired"}});
  const ids=await User.find(adminUserScopeFilter(req)).distinct("_id");
  const rows=await Bonus.find({userId:{$in:ids}}).sort({createdAt:-1}).limit(500).lean();
  res.json({success:true,bonuses:rows.map(b=>({...b,amountUSD:Number(b.amountUSD??b.amountUSDT??0)}))});
 }catch(e){console.error("admin bonuses",e);res.status(500).json({success:false,message:"Unable to load bonuses"});}
});
app.post("/api/admin/bonuses",auth,admin,async(req,res)=>{
 try{
  const title=String(req.body?.title||"Bonus").trim().slice(0,120);
  const message=String(req.body?.message||"").trim().slice(0,2000);
  const amount=Number(req.body?.amountUSD);
  const expiresAt=new Date(req.body?.expiresAt);
  const target=String(req.body?.target||"all");
  const ids=Array.isArray(req.body?.userIds)?req.body.userIds.map(String).filter(mongoose.isValidObjectId):[];
  if(!Number.isFinite(amount)||amount<=0||amount>1000000)return res.status(400).json({success:false,message:"Enter a valid bonus amount in USD"});
  if(!Number.isFinite(expiresAt.getTime())||expiresAt<=new Date())return res.status(400).json({success:false,message:"Expiry must be a future date and time"});
  if(target!=="all"&&!ids.length)return res.status(400).json({success:false,message:"Select at least one user"});
  const users=await User.find(adminTargetUserFilter(req,target,ids)).select("_id").lean();
  if(!users.length)return res.status(400).json({success:false,message:"No eligible users found"});
  const rounded=Number(amount.toFixed(2));
  const docs=users.map(u=>({userId:u._id,createdBy:String(req.auth?.username||req.auth?.id||"admin"),title,message,amountUSD:rounded,currency:"USD",amountUSDT:rounded,expiresAt,status:"active"}));
  const created=await Bonus.insertMany(docs);
  const byUser=new Map(created.map(x=>[String(x.userId),x]));
  await Notification.insertMany(users.map(u=>({userId:u._id,type:"bonus_reward",title,text:message||"A cash bonus is available. Open Notifications to claim it.",metadata:{source:"sweet-admin",bonusId:String(byUser.get(String(u._id))._id),amountUSD:rounded,expiresAt}})));
  res.json({success:true,count:created.length,amountUSD:rounded});
 }catch(e){console.error("create bonuses",e);res.status(500).json({success:false,message:"Unable to create bonuses"});}
});
app.get("/api/me/bonuses",auth,async(req,res)=>{
 try{
  const now=new Date();
  await Bonus.updateMany({userId:req.auth.id,status:"active",expiresAt:{$lte:now},claimedAt:null},{$set:{status:"expired"}});
  const rows=await Bonus.find({userId:req.auth.id}).sort({createdAt:-1}).limit(100).lean();
  res.set("Cache-Control","no-store");res.json({success:true,bonuses:rows});
 }catch(e){res.status(500).json({success:false,message:"Unable to load bonuses"});}
});
app.post("/api/me/bonuses/:id/claim",auth,async(req,res)=>{
 let session;
 try{
  session=await mongoose.startSession();let result;
  await session.withTransaction(async()=>{
   const now=new Date();
   const bonus=await Bonus.findOne({_id:req.params.id,userId:req.auth.id}).session(session);
   if(!bonus)throw Object.assign(new Error("Bonus not found"),{status:404});
   if(bonus.status==="claimed"||bonus.claimedAt)throw Object.assign(new Error("Bonus already claimed"),{status:409});
   if(bonus.status==="expired"||bonus.expiresAt<=now){
    await Bonus.updateOne({_id:bonus._id,userId:req.auth.id,status:"active"},{$set:{status:"expired"}},{session});
    throw Object.assign(new Error("Bonus has expired"),{status:410});
   }
   const claimed=await Bonus.updateOne({_id:bonus._id,userId:req.auth.id,status:"active",claimedAt:null,expiresAt:{$gt:now}},{$set:{status:"claimed",claimedAt:now}},{session});
   if(!claimed.modifiedCount)throw Object.assign(new Error("Bonus is no longer available"),{status:409});
   const user=await User.findById(req.auth.id).session(session);
   if(!user)throw Object.assign(new Error("User not found"),{status:404});
   const wallet=walletMap(user),amount=Number(bonus.amountUSD??bonus.amountUSDT??0);
   setWalletBalance(user,"USDT",Number((Number(wallet.USDT||0)+amount).toFixed(2)));
   syncLegacyBalance(user);await user.save({session});
   await Transaction.create([{userId:user._id,type:"bonus",amount,currency:"USD",convertedAmountUSDT:amount,status:"approved",note:"USD cash bonus claimed: "+bonus.title,reviewedAt:now}],{session});
   result={amountUSD:amount,bonusId:String(bonus._id),user:publicUser(user)};
  });
  res.json({success:true,...result});
 }catch(e){console.error("claim bonus",e);res.status(e.status||500).json({success:false,message:e.message||"Unable to claim bonus"});}
 finally{if(session)await session.endSession();}
});

app.get("/api/me/notifications",auth,async(req,res)=>{
  try{
    // Never expose legacy registration-broadcast alerts to any account.
    const privateFilter={userId:req.auth.id,type:{$ne:"new_user_registered"}};
    const rows=await Notification.find(privateFilter).sort({createdAt:-1}).limit(100).lean();
    const unreadCount=await Notification.countDocuments({...privateFilter,read:false});
    res.set("Cache-Control","no-store");
    res.json({success:true,notifications:rows,unreadCount});
  }catch(e){console.error("load notifications",e);res.status(500).json({success:false,message:"Unable to load notifications"});}
});
app.post("/api/me/notifications/:id/read",auth,async(req,res)=>{
  try{
    const r=await Notification.updateOne({_id:req.params.id,userId:req.auth.id},{$set:{read:true}});
    if(!r.matchedCount)return res.status(404).json({success:false,message:"Notification not found"});
    res.json({success:true});
  }catch(e){res.status(500).json({success:false,message:"Unable to mark notification as read"});}
});
app.post("/api/me/notifications/read-all",auth,async(req,res)=>{
  try{await Notification.updateMany({userId:req.auth.id,read:false},{$set:{read:true}});res.json({success:true});}
  catch(e){res.status(500).json({success:false,message:"Unable to mark notifications as read"});}
});

app.get("/api/public/live-activities",async(req,res)=>{
 try{
  const [withdrawals,spinUsers,manualItems,settings]=await Promise.all([
   Transaction.find({type:"withdrawal",status:"approved"}).sort({reviewedAt:-1,createdAt:-1}).limit(1000).select("userId amount currency convertedAmountUSDT reviewedAt createdAt").lean(),
   User.find({role:"user","spinHistory.claimStatus":"claimed"}).select("_id phone spinHistory").limit(1000).lean(),
   LiveActivityItem.find({active:true}).sort({createdAt:-1}).limit(100).lean(),
   LiveActivitySettings.findOne({key:"global"}).lean()
  ]);
  const enabled=settings?.enabled!==false,speedSeconds=Math.max(30,Math.min(300,Number(settings?.speedSeconds||120)));
  if(!enabled){res.set("Cache-Control","no-store");return res.json({success:true,enabled:false,speedSeconds,activities:[]});}
  const userIds=[...new Set(withdrawals.map(x=>String(x.userId||"")).filter(Boolean))];
  const users=userIds.length?await User.find({_id:{$in:userIds}}).select("_id phone").lean():[];
  const phoneById=new Map(users.map(u=>[String(u._id),String(u.phone||"")]));
  const maskPhone=(value)=>{const raw=String(value||"").trim(),digits=raw.replace(/\D/g,"");if(digits.length<6)return "******";const prefix=digits.slice(0,Math.min(3,digits.length-3));return (raw.startsWith("+")?"+":"")+prefix+"****"+digits.slice(-3);};
  const shuffle=(items)=>{const copy=items.slice();for(let i=copy.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[copy[i],copy[j]]=[copy[j],copy[i]];}return copy;};
  const byUser=new Map();
  const addCandidate=(userId,row)=>{
   if(!userId||row.phone==="******")return;
   const key=String(userId);
   if(!byUser.has(key))byUser.set(key,[]);
   byUser.get(key).push(row);
  };
  for(const t of withdrawals){
   const uid=String(t.userId||""),amount=Number(t.convertedAmountUSDT!=null?t.convertedAmountUSDT:t.amount||0);
   if(!uid||!Number.isFinite(amount)||amount<=0)continue;
   addCandidate(uid,{kind:"withdrawal",phone:maskPhone(phoneById.get(uid)),message:"Congratulations! Withdrawal completed",amountUSDT:Number(amount.toFixed(2)),displayAmount:Number(amount.toFixed(2)).toLocaleString("en-US")+" USDT",createdAt:t.reviewedAt||t.createdAt});
  }
  for(const u of spinUsers){
   for(const spin of (u.spinHistory||[])){
    if(spin.claimStatus!=="claimed"||spin.prizeId==="no_reward")continue;
    const credited=Number(spin.creditedUSDT||0);
    const label=credited>0?credited.toLocaleString("en-US",{maximumFractionDigits:2})+" USDT":String(spin.label||"Lucky Spin prize");
    addCandidate(u._id,{kind:"spin",phone:maskPhone(u.phone),message:"Congratulations! You won a Lucky Spin prize",amountUSDT:credited>0?credited:null,displayAmount:label,createdAt:spin.claimedAt||spin.createdAt});
   }
  }
  // One genuine activity per account: prevents one frequent user dominating the ticker.
  const uniqueRows=[];
  for(const candidates of byUser.values())uniqueRows.push(shuffle(candidates)[0]);
  const promoRows=manualItems.map(item=>({kind:"promotion",phone:maskPhone(item.phone),message:item.message,displayAmount:item.amountText,sourceLabel:"PROMO",createdAt:item.createdAt}));
  // Clearly labelled fictional demo entries; these are display samples, not transactions or user records.
  const demoRows=[];
  for(let n=1;n<=75;n++){
   const isWithdrawal=n%2===1;
   const amount=isWithdrawal?(n===1?56726.85:Number((150+Math.random()*18000).toFixed(2))):Number((5+Math.random()*2500).toFixed(2));
   const suffix=String(n).padStart(3,"0");
   demoRows.push({kind:"demo",demoType:isWithdrawal?"withdrawal":"spin",phone:"959****"+suffix,
    message:isWithdrawal?"Withdrawal completed":"Lucky Spin prize",
    displayAmount:amount.toLocaleString("en-US",{minimumFractionDigits:2,maximumFractionDigits:2})+" USDT",
    createdAt:null});
  }
  // The requested sample phone is always the final ticker item.
  demoRows.push({kind:"demo",demoType:"withdrawal",phone:"959****243",message:"Withdrawal completed",
   displayAmount:"1,250.00 USDT",createdAt:null});
  const priorityPhone=(phone)=>String(phone||"").replace(/\D/g,"").startsWith("959")&&String(phone||"").replace(/\D/g,"").endsWith("243");
  const priorityRows=uniqueRows.filter(row=>priorityPhone(row.phone));
  let rows=shuffle(uniqueRows.filter(row=>!priorityPhone(row.phone)));
  const promos=shuffle(promoRows.filter(row=>!priorityPhone(row.phone)));
  const queues={withdrawal:shuffle(rows.filter(x=>x.kind==="withdrawal")),spin:shuffle(rows.filter(x=>x.kind==="spin")),promotion:promos,demo:shuffle(demoRows.slice(0,-1))};
  const mixed=[];
  while(queues.withdrawal.length||queues.spin.length||queues.promotion.length){
   const available=Object.keys(queues).filter(k=>queues[k].length);
   let choices=available;
   if(mixed.length>=1){
    const alternatives=available.filter(k=>k!==mixed[mixed.length-1].kind);
    if(alternatives.length)choices=alternatives;
   }
   const kind=choices[Math.floor(Math.random()*choices.length)];
   mixed.push(queues[kind].pop());
  }
  // Keep the requested 959****243 account at the very end, if it has a genuine eligible event.
  if(priorityRows.length)mixed.push(shuffle(priorityRows)[0]);
  res.set("Cache-Control","no-store");
  res.json({success:true,enabled:true,speedSeconds,activities:mixed,uniqueAccountCount:uniqueRows.length});
 }catch(e){console.error("Public live activities",e);res.status(500).json({success:false,message:"Unable to load live activities"});}
});

app.get("/api/transactions",auth,async(req,res)=>{
  res.json({success:true,transactions:await Transaction.find({userId:req.auth.id}).sort({createdAt:-1})});
});
app.get("/api/messages",auth,async(req,res)=>{
  res.json({success:true,messages:await Message.find({userId:req.auth.id}).sort({createdAt:-1})});
});
app.post("/api/messages/:id/read",auth,async(req,res)=>{
  await Message.updateOne({_id:req.params.id,userId:req.auth.id},{$set:{read:true}});
  res.json({success:true});
});

app.post("/api/me/presence",auth,vipChannelAccess,async(req,res)=>{
  try{
    const now=new Date();
    await User.updateOne({_id:req.auth.id,role:"user"},{$set:{lastSeenAt:now}});
    res.set("Cache-Control","no-store");
    res.json({success:true,lastSeenAt:now});
  }catch(e){
    console.error("VIP Channel presence heartbeat",e.message);
    res.status(500).json({success:false,message:"Unable to update online status"});
  }
});

app.get("/api/chat",auth,async(req,res)=>{
  try{
    const filter={userId:req.auth.id,$or:[{subject:"Customer Service"},{sender:"admin"},{sender:"user"}]};
    const unread=await Message.countDocuments({userId:req.auth.id,sender:"admin",read:false});
    await Message.updateMany({userId:req.auth.id,sender:"admin",read:false},{$set:{read:true,readAt:new Date()}});
    const messages=await Message.find(filter).sort({createdAt:1}).lean();
    res.set("Cache-Control","no-store");
    res.json({success:true,messages,unread});
  }catch(e){
    console.error("chat load",e);
    res.status(500).json({success:false,message:"Unable to load customer service chat"});
  }
});

async function getSweetSupportAutoReplyEnabled(){
  const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
  const value=row&&row.value&&typeof row.value==="object"?row.value:{};
  return value.autoReplyEnabled!==false;
}

const SWEET_SUPPORT_AUTO_REPLY_DEFAULTS=Object.freeze({
  agent:"Your request to speak with a customer service agent has been received. Our team will review your message and assist you shortly.",
  deposit:"For deposit assistance, please check your Deposit History and review the transaction status. If it is still pending or has failed, please share the transaction reference or a screenshot so our team can investigate. Never share your password or verification codes.",
  withdrawal:"For withdrawal assistance, please check your Withdrawal History and confirm the current status. If you see an error or the request is delayed, please share the transaction reference and the error message. Never share your password or verification codes.",
  account:"For account assistance, please tell us whether you cannot sign in, verify your account, or update your details, and include the exact error message. For your security, do not send your password or one-time verification codes.",
  vip:"For VIP level assistance, please check the requirements shown in your VIP section and tell us your current level and the requirement you are asking about. Our team can review your account details.",
  commission:"For commission assistance, please check your order or task history and share the related reference, expected amount, and credited amount. Our team can review the calculation.",
  order:"For order or task assistance, please open your Order History and check the current status. Share the order reference and any error message so our team can investigate.",
  greeting:"Hello! Thank you for contacting Sweet Customer Support. Please describe the issue you need help with, and I will guide you to the right support information.",
  image:"Thank you for sharing the image. Our customer service team will review it. If possible, please also describe the issue and include the related transaction or order reference.",
  fallback:"Thank you for contacting Sweet Customer Support. I can help with deposits, withdrawals, account access, VIP levels, commissions, and orders. Please share a few more details about the issue so we can guide you.",
  closing:"Our customer service team will contact you as soon as possible."
});

async function sweetSupportAutoReply(userText,hasImage=false){
  const text=String(userText||"").toLowerCase();
  let key="fallback";
  if(/\b(agent|human|person|representative|live support)\b/.test(text))key="agent";
  else if(/\b(deposit|top.?up|add funds|payment|funding)\b/.test(text))key="deposit";
  else if(/\b(withdraw|withdrawal|cash.?out|payout)\b/.test(text))key="withdrawal";
  else if(/\b(login|log in|sign.?in|password|account|verification|verify)\b/.test(text))key="account";
  else if(/\b(vip|level|upgrade|membership)\b/.test(text))key="vip";
  else if(/\b(commission|profit|earning|income|rate)\b/.test(text))key="commission";
  else if(/\b(order|task|product|activation|complete)\b/.test(text))key="order";
  else if(/\b(hello|hi|hey|good morning|good afternoon|good evening)\b/.test(text))key="greeting";
  else if(hasImage)key="image";

  let saved={};
  try{
    const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
    const value=row&&row.value&&typeof row.value==="object"?row.value:{};
    saved=value.autoReplyMessages&&typeof value.autoReplyMessages==="object"?value.autoReplyMessages:{};
  }catch(error){
    console.error("Sweet support auto reply settings read:",error.message);
  }
  const answer=typeof saved[key]==="string"?saved[key]:SWEET_SUPPORT_AUTO_REPLY_DEFAULTS[key];
  const closing=typeof saved.closing==="string"?saved.closing:SWEET_SUPPORT_AUTO_REPLY_DEFAULTS.closing;
  return closing?String(answer)+" "+closing:String(answer);
}

function sweetSupportAutoReplyMessages(value){
  const saved=value&&typeof value.autoReplyMessages==="object"&&value.autoReplyMessages?value.autoReplyMessages:{};
  return Object.fromEntries(Object.keys(SWEET_SUPPORT_AUTO_REPLY_DEFAULTS).map(key=>[
    key,typeof saved[key]==="string"?saved[key]:SWEET_SUPPORT_AUTO_REPLY_DEFAULTS[key]
  ]));
}
function authorizeSweetSupportSettingsBridge(req,res){
  const key=String(req.headers["x-deposit-settings-key"]||"");
  if(!process.env.DEPOSIT_SETTINGS_KEY||key!==process.env.DEPOSIT_SETTINGS_KEY){
    res.status(401).json({success:false,message:"Unauthorized"});
    return false;
  }
  return true;
}
app.get("/api/internal/sweet-auto-replies",async(req,res)=>{
  if(!authorizeSweetSupportSettingsBridge(req,res))return;
  try{
    const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
    const value=row&&row.value&&typeof row.value==="object"?row.value:{};
    res.set("Cache-Control","no-store");
    res.json({success:true,messages:sweetSupportAutoReplyMessages(value)});
  }catch(error){
    console.error("Sweet auto reply settings read:",error.message);
    res.status(500).json({success:false,message:"Unable to load Sweet auto reply messages"});
  }
});
app.put("/api/internal/sweet-auto-replies",async(req,res)=>{
  if(!authorizeSweetSupportSettingsBridge(req,res))return;
  try{
    const supplied=req.body?.messages;
    if(!supplied||typeof supplied!=="object"||Array.isArray(supplied))
      return res.status(400).json({success:false,message:"Auto reply messages are required"});
    const messages={};
    for(const key of Object.keys(SWEET_SUPPORT_AUTO_REPLY_DEFAULTS)){
      const value=String(supplied[key]??"").trim();
      const maxLength=key==="closing"?500:2000;
      if(key!=="closing"&&!value)
        return res.status(400).json({success:false,message:"Every auto reply message must contain text"});
      if(value.length>maxLength)
        return res.status(400).json({success:false,message:key+" message is too long"});
      messages[key]=value;
    }
    const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
    const current=row&&row.value&&typeof row.value==="object"?row.value:{};
    const updatedAt=new Date();
    const next={...current,autoReplyMessages:messages};
    await PlatformSetting.findOneAndUpdate(
      {key:"vip_channel_control"},
      {$set:{value:next,updatedAt}},
      {upsert:true,new:true,setDefaultsOnInsert:true}
    );
    res.set("Cache-Control","no-store");
    res.json({success:true,messages,message:"Sweet auto reply messages saved"});
  }catch(error){
    console.error("Sweet auto reply settings update:",error.message);
    res.status(500).json({success:false,message:"Unable to save Sweet auto reply messages"});
  }
});

app.get("/api/admin/sweet-auto-replies",auth,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
    const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
    const value=row&&row.value&&typeof row.value==="object"?row.value:{};
    res.set("Cache-Control","no-store");
    res.json({success:true,messages:sweetSupportAutoReplyMessages(value)});
  }catch(error){
    console.error("Sweet auto reply admin read:",error.message);
    res.status(500).json({success:false,message:"Unable to load Sweet auto reply messages"});
  }
});
app.put("/api/admin/sweet-auto-replies",auth,async(req,res)=>{
  if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});
  try{
    const supplied=req.body?.messages;
    if(!supplied||typeof supplied!=="object"||Array.isArray(supplied))
      return res.status(400).json({success:false,message:"Auto reply messages are required"});
    const messages={};
    for(const key of Object.keys(SWEET_SUPPORT_AUTO_REPLY_DEFAULTS)){
      const value=String(supplied[key]??"").trim();
      const maxLength=key==="closing"?500:2000;
      if(key!=="closing"&&!value)
        return res.status(400).json({success:false,message:"Every auto reply message must contain text"});
      if(value.length>maxLength)
        return res.status(400).json({success:false,message:key+" message is too long"});
      messages[key]=value;
    }
    const row=await PlatformSetting.findOne({key:"vip_channel_control"}).lean();
    const current=row&&row.value&&typeof row.value==="object"?row.value:{};
    const updatedAt=new Date();
    const next={...current,autoReplyMessages:messages};
    await PlatformSetting.findOneAndUpdate(
      {key:"vip_channel_control"},
      {$set:{value:next,updatedAt}},
      {upsert:true,new:true,setDefaultsOnInsert:true}
    );
    const forwarded=String(req.headers["x-forwarded-for"]||"").split(",")[0].trim();
    const ip=(forwarded||String(req.ip||"unknown")).replace(/^::ffff:/,"").slice(0,64);
    await VipChannelControlAudit.create({
      actor:String(req.auth.username||"main-admin").slice(0,100),
      changes:{autoReplyMessages:"updated"},
      ip,createdAt:updatedAt
    });
    res.set("Cache-Control","no-store");
    res.json({success:true,messages,message:"Sweet auto reply messages saved"});
  }catch(error){
    console.error("Sweet auto reply admin update:",error.message);
    res.status(500).json({success:false,message:"Unable to save Sweet auto reply messages"});
  }
});

app.post("/api/chat/session/open",auth,async(req,res)=>{
  try{
    await User.collection.updateOne({_id:new mongoose.Types.ObjectId(req.auth.id)},{$set:{customerServiceAutoReplyPaused:false,customerServiceAutoReplyPausedAt:null}});
    res.set("Cache-Control","no-store");
    res.json({success:true,autoReplyPaused:false});
  }catch(e){
    console.error("chat session open",e.message);
    res.status(500).json({success:false,message:"Unable to start customer service session"});
  }
});

app.post("/api/chat/send",auth,async(req,res)=>{
  try{
    const text=String(req.body?.text||"").trim();
    const image=String(req.body?.image||"").trim();
    const quickSupport=req.body?.quickSupport===true;
    if(!text && !image)return res.status(400).json({success:false,message:"Message or image is required"});
    if(text.length>2000)return res.status(400).json({success:false,message:"Message is too long"});
    if(image && !/^data:image\/(jpeg|jpg|png|webp);base64,/i.test(image))return res.status(400).json({success:false,message:"Invalid image"});
    if(image.length>1600000)return res.status(400).json({success:false,message:"Image is too large"});
    const message=await Message.create({
      userId:req.auth.id,
      subject:"Customer Service",
      text,
      image,
      quickSupport,
      sender:"user",
      read:true,
      readByAdmins:[],
      createdAt:new Date()
    });
    let botMessage=null;
    try{
      const userState=await User.collection.findOne({_id:new mongoose.Types.ObjectId(req.auth.id)},{projection:{customerServiceAutoReplyPaused:1}});
      const autoReplyEnabled=quickSupport?true:await getSweetSupportAutoReplyEnabled();
      if(userState?.customerServiceAutoReplyPaused!==true&&autoReplyEnabled)botMessage=await Message.create({
        userId:req.auth.id,
        subject:"Customer Service",
        text:await sweetSupportAutoReply(text,!!image),
        sender:"bot",
        senderName:"Sweet Support Assistant",
        read:true,
        readByAdmins:[],
        createdAt:new Date()
      });
    }catch(botError){
      console.error("Sweet support auto reply failed:",botError.message);
    }
    res.json({success:true,message,botMessage});
  }catch(e){
    console.error("chat send",e);
    res.status(500).json({success:false,message:"Unable to send message"});
  }
});

app.get("/api/chat/notice",auth,async(req,res)=>{
  try{
    const unread=await Message.countDocuments({
      userId:req.auth.id,
      sender:"admin",
      read:false
    });
    res.json({success:true,unread});
  }catch(e){
    console.error("chat notice",e);
    res.status(500).json({success:false,message:"Unable to check chat notice"});
  }
});
app.get("/api/team",auth,async(req,res)=>{
  const user=await User.findById(req.auth.id);
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  const members=await User.find({referredBy:user.referralCode}).select("username email createdAt creditPoints");
  res.json({
    success:true,
    referralCode:user.referralCode||"",
    referralLink:"",
    referralBonus:Number(user.referralBonus||0),
    referralCount:members.length,
    bonusPerReferral:5,
    members
  });
});

app.get("/api/auth/validate-invite/:code",async(req,res)=>{
  try{
    const code=String(req.params.code||"").trim().toUpperCase();
    if(!code)return res.json({success:true,valid:false,message:"Invite code is required"});
    const adminInvite=await InviteCode.findOne({
      code,
      $or:[
        {active:true},
        {active:false,usedAt:{$ne:null}}
      ]
    }).select("code ownerAdminUsername useCount active");
    if(adminInvite){
      return res.json({
        success:true,valid:true,type:"admin",
        code:adminInvite.code,
        ownerAdminUsername:adminInvite.ownerAdminUsername||"",
        bonus:0,
        reusable:true,
        useCount:Number(adminInvite.useCount||0),
        message:"Valid platform invite code. This code can be used by multiple people until revoked."
      });
    }
    const referrer=await User.findOne({referralCode:code,role:"user"}).select("username referralCode");
    if(referrer){
      return res.json({
        success:true,valid:true,type:"user",
        code:referrer.referralCode,
        username:referrer.username,
        bonus:5,
        bonusCurrency:"USDT",
        message:"Valid invite code. 5 USDT will be credited to the inviter after registration."
      });
    }
    return res.json({success:true,valid:false,message:"Invalid or inactive invite code"});
  }catch(e){
    res.status(500).json({success:false,message:"Unable to validate invite code"});
  }
});

/* Admin */
app.get("/api/admin/live-activities",auth,admin,async(req,res)=>{try{let settings=await LiveActivitySettings.findOne({key:"global"});if(!settings)settings=await LiveActivitySettings.create({key:"global",enabled:true,speedSeconds:120});const items=await LiveActivityItem.find().sort({createdAt:-1}).limit(500).lean();res.set("Cache-Control","no-store");res.json({success:true,settings:{enabled:settings.enabled!==false,speedSeconds:Math.max(30,Math.min(300,Number(settings.speedSeconds||120)))},items,total:items.length,activeCount:items.filter(x=>x.active!==false).length});}catch(e){console.error("Admin live activities load",e);res.status(500).json({success:false,message:"Unable to load live activities"});}});
app.patch("/api/admin/live-activities/settings",auth,admin,async(req,res)=>{try{const enabled=req.body?.enabled===true||String(req.body?.enabled).toLowerCase()==="true";const speedSeconds=Number(req.body?.speedSeconds);if(!Number.isInteger(speedSeconds)||speedSeconds<30||speedSeconds>300)return res.status(400).json({success:false,message:"Speed must be between 30 and 300 seconds"});const settings=await LiveActivitySettings.findOneAndUpdate({key:"global"},{$set:{enabled,speedSeconds,updatedAt:new Date()}},{new:true,upsert:true,setDefaultsOnInsert:true});res.json({success:true,settings:{enabled:settings.enabled,speedSeconds:settings.speedSeconds}});}catch(e){console.error("Admin live activity settings",e);res.status(500).json({success:false,message:"Unable to save live activity settings"});}});
app.post("/api/admin/live-activities",auth,admin,async(req,res)=>{try{const phone=String(req.body?.phone||"").trim(),message=String(req.body?.message||"").trim(),amountText=String(req.body?.amountText||"").trim();if(phone.length<5||phone.length>40)return res.status(400).json({success:false,message:"Phone number must be 5 to 40 characters"});if(!message||message.length>180)return res.status(400).json({success:false,message:"Message must be 1 to 180 characters"});if(!amountText||amountText.length>50)return res.status(400).json({success:false,message:"Amount text must be 1 to 50 characters"});const item=await LiveActivityItem.create({phone,message,amountText,active:true});res.status(201).json({success:true,item});}catch(e){console.error("Admin live activity create",e);res.status(500).json({success:false,message:"Unable to add live activity"});}});
app.patch("/api/admin/live-activities/:id",auth,admin,async(req,res)=>{try{if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid activity id"});const update={};if(req.body?.phone!==undefined){update.phone=String(req.body.phone).trim();if(update.phone.length<5||update.phone.length>40)return res.status(400).json({success:false,message:"Phone number must be 5 to 40 characters"});}if(req.body?.message!==undefined){update.message=String(req.body.message).trim();if(!update.message||update.message.length>180)return res.status(400).json({success:false,message:"Message must be 1 to 180 characters"});}if(req.body?.amountText!==undefined){update.amountText=String(req.body.amountText).trim();if(!update.amountText||update.amountText.length>50)return res.status(400).json({success:false,message:"Amount text must be 1 to 50 characters"});}if(req.body?.active!==undefined)update.active=req.body.active===true||String(req.body.active).toLowerCase()==="true";const item=await LiveActivityItem.findByIdAndUpdate(req.params.id,{$set:update},{new:true,runValidators:true});if(!item)return res.status(404).json({success:false,message:"Activity not found"});res.json({success:true,item});}catch(e){console.error("Admin live activity update",e);res.status(500).json({success:false,message:"Unable to update live activity"});}});
app.delete("/api/admin/live-activities/:id",auth,admin,async(req,res)=>{try{if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid activity id"});const item=await LiveActivityItem.findByIdAndDelete(req.params.id);if(!item)return res.status(404).json({success:false,message:"Activity not found"});res.json({success:true,deleted:true});}catch(e){console.error("Admin live activity delete",e);res.status(500).json({success:false,message:"Unable to delete live activity"});}});
app.get("/api/admin/announcements",auth,admin,async(req,res)=>{
  try{
    const rows=await Announcement.find().sort({createdAt:-1}).limit(100).lean();
    res.json({success:true,announcements:rows});
  }catch(e){res.status(500).json({success:false,message:"Unable to load announcements"});}
});
app.post("/api/admin/announcements",auth,admin,async(req,res)=>{
  try{
    const title=String(req.body?.title||"").trim().slice(0,120);
    const text=String(req.body?.text||"").trim().slice(0,5000);
    const image=String(req.body?.image||"").trim();
    const audience=String(req.body?.audience||"all");
    let recipientIds=[];
    if(audience==="selected"){
      recipientIds=[...new Set((Array.isArray(req.body?.recipientIds)?req.body.recipientIds:[]).map(x=>String(x).trim()).filter(x=>mongoose.isValidObjectId(x)))];
      if(!recipientIds.length)return res.status(400).json({success:false,message:"Select at least one user"});
      const count=await User.countDocuments({_id:{$in:recipientIds},role:"user"});
      if(count!==recipientIds.length)return res.status(400).json({success:false,message:"One or more selected users were not found"});
    }else if(audience!=="all")return res.status(400).json({success:false,message:"Invalid audience"});
    if(!title&&!text&&!image)return res.status(400).json({success:false,message:"Add a title, message or image"});
    if(image&&(!/^data:image\/(png|jpe?g|webp|gif);base64,/i.test(image)||image.length>1400000))
      return res.status(400).json({success:false,message:"Image must be PNG, JPG, WEBP or GIF and smaller than 1 MB"});
    const announcement=await Announcement.create({title,text,image,audience,recipientIds,createdBy:req.auth.username||"admin"});
    res.status(201).json({success:true,announcement});
  }catch(e){console.error("create announcement",e);res.status(500).json({success:false,message:"Unable to create announcement"});}
});
app.delete("/api/admin/announcements/:id",auth,admin,async(req,res)=>{
  try{
    const row=await Announcement.findByIdAndDelete(req.params.id);
    if(!row)return res.status(404).json({success:false,message:"Announcement not found"});
    res.json({success:true,deleted:true});
  }catch(e){res.status(500).json({success:false,message:"Unable to delete announcement"});}
});
app.get("/api/admin/activity",auth,admin,async(req,res)=>{
  try{
    const filter={};
    if(req.auth?.adminType!=="superadmin")filter.ownerAdminId=String(req.auth.id);
    const rows=await AdminActivity.find(filter).sort({createdAt:-1}).limit(200).lean();
    res.set("Cache-Control","no-store");
    res.json({success:true,activities:rows});
  }catch(e){console.error("admin activity",e);res.status(500).json({success:false,message:"Unable to load registration and login activity"});}
});
app.get("/api/admin/users",auth,admin,async(req,res)=>{
  const users=await User.find().sort({createdAt:-1}).lean();
  const duplicateIpRows=await User.aggregate([
    {$match:{role:"user",registrationIpHash:{$type:"string",$ne:""}}},
    {$group:{_id:"$registrationIpHash",count:{$sum:1}}},
    {$match:{count:{$gt:1}}}
  ]);
  const duplicateIpHashes=new Set(duplicateIpRows.map(row=>String(row._id)));
  const safeUsers=users.map(({passwordHash,withdrawalPasswordHash,registrationIpHash,...user})=>({
    ...user,duplicateRegistrationIp:!!registrationIpHash&&duplicateIpHashes.has(String(registrationIpHash))
  }));
  res.set("Cache-Control","no-store");
  res.json({success:true,users:safeUsers});
});
app.get("/api/admin/dashboard/income",auth,admin,async(req,res)=>{
  try{
    const parts=new Intl.DateTimeFormat("en-CA",{timeZone:"Asia/Yangon",year:"numeric",month:"2-digit"}).formatToParts(new Date());
    const p=Object.fromEntries(parts.map(x=>[x.type,x.value]));
    const y=Number(p.year),m=Number(p.month),offsetMs=390*60*1000;
    const previousMonthStart=new Date(Date.UTC(y,m-2,1)-offsetMs);
    const currentMonthStart=new Date(Date.UTC(y,m-1,1)-offsetMs);
    const nextMonthStart=new Date(Date.UTC(y,m,1)-offsetMs);
    const dayStart=yangonProfitWindows().dayStart;
    const lastSevenDaysStart=new Date(dayStart.getTime()-6*86400000);

    const orders=await Order.find({
      status:"completed",
      createdAt:{$gte:previousMonthStart,$lt:nextMonthStart}
    }).select("userId commission commissionUSDT currency createdAt").lean();
    const orderUserIds=[...new Set(orders.map(x=>String(x.userId||"")).filter(Boolean))];
    const orderUsers=orderUserIds.length?await User.find({_id:{$in:orderUserIds},role:"user"}).select("_id currency").lean():[];
    const userMap=new Map(orderUsers.map(u=>[String(u._id),u]));
    const currentIncomeByUser=new Map(),previousIncomeByUser=new Map();
    let estimatedLegacyOrders=0;
    for(const order of orders){
      const userId=String(order.userId||"");
      if(!userMap.has(userId))continue;
      let amountUSDT=Number(order.commissionUSDT);
      if(order.commissionUSDT===null||order.commissionUSDT===undefined||!Number.isFinite(amountUSDT)){
        const currency=order.currency||userMap.get(userId)?.currency||"USDT";
        amountUSDT=convertCurrencyAmount(Number(order.commission||0),currency,"USDT");
        estimatedLegacyOrders++;
      }
      if(!Number.isFinite(amountUSDT)||amountUSDT<0)continue;
      const target=new Date(order.createdAt||0)>=currentMonthStart?currentIncomeByUser:previousIncomeByUser;
      target.set(userId,Number(((target.get(userId)||0)+amountUSDT).toFixed(2)));
    }

    const rateBranches=Object.entries(CURRENCY_RATES).map(([currency,rate])=>({
      case:{$eq:[{$toUpper:{$ifNull:["$currency","USDT"]}},currency]},
      then:rate
    }));
    const rateExpression={$switch:{branches:rateBranches,default:1}};
    const normalizedType={$toLower:{$ifNull:["$type",""]}};
    const fallbackAmount={$divide:[{$ifNull:["$amount",0]},rateExpression]};
    const convertedAmount={$ifNull:["$convertedAmountUSDT",null]};
    const amountUSDT={$cond:[
      {$in:[normalizedType,["withdrawal","withdraw"]]},
      {$cond:[
        {$gt:[{$ifNull:["$debitedAmount",0]},0]},
        "$debitedAmount",
        {$cond:[{$ne:[convertedAmount,null]},convertedAmount,fallbackAmount]}
      ]},
      {$cond:[{$ne:[convertedAmount,null]},convertedAmount,fallbackAmount]}
    ]};
    const transactionFacets=await Transaction.aggregate([
      {$match:{status:"approved",type:{$in:["deposit","withdrawal","withdraw"]}}},
      {$addFields:{normalizedType,amountUSDT}},
      {$facet:{
        allTime:[
          {$group:{_id:{userId:"$userId",type:"$normalizedType"},amountUSDT:{$sum:"$amountUSDT"}}}
        ],
        monthly:[
          {$match:{createdAt:{$gte:previousMonthStart,$lt:nextMonthStart}}},
          {$group:{_id:{userId:"$userId",type:"$normalizedType",period:{$cond:[{$gte:["$createdAt",currentMonthStart]},"current","previous"]}},amountUSDT:{$sum:"$amountUSDT"}}}
        ],
        dailyDeposits:[
          {$match:{normalizedType:"deposit",createdAt:{$gte:lastSevenDaysStart,$lt:nextMonthStart}}},
          {$group:{_id:{userId:"$userId",day:{$dateToString:{format:"%Y-%m-%d",date:"$createdAt",timezone:"Asia/Yangon"}}},amountUSDT:{$sum:"$amountUSDT"}}}
        ]
      }}
    ]);
    const facets=transactionFacets[0]||{allTime:[],monthly:[],dailyDeposits:[]};
    const rows=(map)=>[...map.entries()].map(([userId,amountUSDT])=>({userId,amountUSDT}));
    res.set("Cache-Control","no-store");
    res.json({
      success:true,
      currentMonthByUser:rows(currentIncomeByUser),
      previousMonthByUser:rows(previousIncomeByUser),
      allTimeTransactionsByUser:(facets.allTime||[]).map(x=>({userId:String(x._id.userId||""),type:x._id.type,amountUSDT:Number(x.amountUSDT||0)})),
      monthlyTransactionsByUser:(facets.monthly||[]).map(x=>({userId:String(x._id.userId||""),type:x._id.type,period:x._id.period,amountUSDT:Number(x.amountUSDT||0)})),
      dailyDepositsByUser:(facets.dailyDeposits||[]).map(x=>({userId:String(x._id.userId||""),day:x._id.day,amountUSDT:Number(x.amountUSDT||0)})),
      currentMonthStart:currentMonthStart.toISOString(),
      previousMonthStart:previousMonthStart.toISOString(),
      estimatedLegacyOrders
    });
  }catch(e){
    console.error("admin dashboard financial summary",e);
    res.status(500).json({success:false,message:"Unable to load dashboard financial summary"});
  }
});
app.post("/api/admin/users/:id/vip",auth,admin,async(req,res)=>{
  const level=Number(req.body?.vipLevel);
  if(!Number.isInteger(level)||level<0||level>3)return res.status(400).json({success:false,message:"VIP level must be 0, 1, 2 or 3"});
  const user=await User.findByIdAndUpdate(req.params.id,{vipLevel:level},{new:true});
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  await TaskProgress.deleteOne({userId:user._id});
  res.json({success:true,user:publicUser(user)});
});
app.get("/api/admin/transactions/:id/proof",auth,admin,async(req,res)=>{
  try{
    const t=await Transaction.findById(req.params.id).select("proofImage details type").lean();
    if(!t)return res.status(404).json({success:false,message:"Transaction not found"});
    const proofImage=String(t.proofImage||t.details?.proofImage||t.details?.screenshot||"");
    if(!proofImage)return res.status(404).json({success:false,message:"No payment screenshot was saved with this transaction. This record has no image to display."});
    if(!proofImage.startsWith("data:image/")&&!proofImage.startsWith("https://")&&!proofImage.startsWith("http://"))
      return res.status(422).json({success:false,message:"The saved payment screenshot has an unsupported format."});
    res.json({success:true,proofImage});
  }catch(e){
    console.error("load transaction proof",e);
    res.status(500).json({success:false,message:"Unable to load payment screenshot"});
  }
});
app.get("/api/admin/transactions",auth,admin,async(req,res)=>{
  res.json({success:true,transactions:await Transaction.find().sort({createdAt:-1})});
});
app.post("/api/admin/transactions/:id/approve",auth,admin,async(req,res)=>{
  try{
    const t=await Transaction.findById(req.params.id);
    if(!t)return res.status(404).json({success:false,message:"Transaction not found"});
    if(t.status!=="pending")return res.status(400).json({success:false,message:"Transaction already reviewed"});
    const user=await User.findById(t.userId);
    if(!user)return res.status(404).json({success:false,message:"User not found"});
    const requestedCurrency=String(t.currency||user.currency||"USDT").trim().toUpperCase();
    if(!SUPPORTED_CURRENCIES.includes(requestedCurrency))return res.status(400).json({success:false,message:"Unsupported transaction currency; balance was not changed"});
    const currency=requestedCurrency,w=walletMap(user),amount=Number(t.amount);
    if(!Number.isFinite(amount)||amount<=0)return res.status(400).json({success:false,message:"Invalid transaction amount; balance was not changed"});
    let creditedAmountUSDT=null;
    if(t.type==="deposit"){
      creditedAmountUSDT=Number((Number.isFinite(Number(t.convertedAmountUSDT))&&t.convertedAmountUSDT!==null
        ?Number(t.convertedAmountUSDT):convertCurrencyAmount(amount,currency,"USDT")).toFixed(2));
      if(!Number.isFinite(creditedAmountUSDT)||creditedAmountUSDT<=0)return res.status(400).json({success:false,message:"Invalid converted USDT amount; balance was not changed"});
      setWalletBalance(user,"USDT",Number(w.USDT||0)+creditedAmountUSDT);
      applyInsufficientBalanceCredit(user,creditedAmountUSDT);
      t.convertedAmountUSDT=creditedAmountUSDT;
    }
    if(t.type==="withdrawal" && !t.reserved){
      const debitUSDT=Number(convertCurrencyAmount(amount,currency,"USDT").toFixed(2));
      const available=Number(w.USDT||0);
      if(available<debitUSDT)return res.status(400).json({success:false,message:"Insufficient balance",currency,availableBalance:Number(convertCurrencyAmount(available,"USDT",currency).toFixed(2))});
      setWalletBalance(user,"USDT",Number((available-debitUSDT).toFixed(2)));
    }
    syncLegacyBalance(user);await user.save();
    t.status="approved";t.reviewedAt=new Date();t.note=String(req.body?.note||t.note||"");await t.save();
    try{await Notification.create({userId:user._id,type:t.type==="deposit"?"deposit_approved":"withdrawal_approved",title:t.type==="deposit"?"Deposit approved":"Withdrawal approved",text:t.type==="deposit"?"Your deposit has been accepted and credited to your USDT balance.":"Your withdrawal request has been approved.",metadata:{transactionId:String(t._id),amount:Number(t.amount||0),currency:String(t.currency||"USDT"),creditedUSDT:t.type==="deposit"?creditedAmountUSDT:undefined}});}catch(notificationError){console.error("approval notification failed",notificationError.message);}
    res.json({success:true,transaction:t,user:publicUser(user),creditedCurrency:t.type==="deposit"?"USDT":undefined,creditedAmount:t.type==="deposit"?creditedAmountUSDT:undefined});
  }catch(e){
    console.error("approve transaction",e);
    res.status(500).json({success:false,message:"Unable to approve transaction. Please refresh and check transaction status before retrying."});
  }
});
app.post("/api/admin/transactions/:id/reject",auth,admin,async(req,res)=>{
  const reason=String(req.body?.reason||"").trim();
  if(reason.length>1000)return res.status(400).json({success:false,message:"Rejection reason is too long"});
  const t=await Transaction.findById(req.params.id);
  if(!t)return res.status(404).json({success:false,message:"Transaction not found"});
  if(t.status!=="pending")return res.status(400).json({success:false,message:"Transaction already reviewed"});
  const user=await User.findById(t.userId);
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  if(t.type==="withdrawal"&&t.reserved){
    const w=walletMap(user);
    const refundUSDT=Number(t.debitedAmount||convertCurrencyAmount(Number(t.amount||0),normCurrency(t.currency||user.currency),"USDT"));
    setWalletBalance(user,"USDT",Number((Number(w.USDT||0)+refundUSDT).toFixed(2)));
    syncLegacyBalance(user);await user.save();
  }
  t.status="rejected";t.rejectionReason=reason;t.note=reason;t.reviewedAt=new Date();await t.save();
  try{await Notification.create({userId:user._id,type:t.type==="withdrawal"?"withdrawal_rejected":"deposit_rejected",title:t.type==="withdrawal"?"Withdrawal rejected":"Deposit rejected",text:reason||"Your transaction request was rejected by Admin.",metadata:{transactionId:String(t._id),amount:Number(t.amount||0),currency:String(t.currency||"USDT"),reason}});}catch(notificationError){console.error("rejection notification failed",notificationError.message);}
  res.json({success:true,transaction:t,user:publicUser(user)});
});
app.get("/api/me/lucky-spin/tickets",auth,async(req,res)=>{try{const user=await User.findById(req.auth.id).select("spinTickets");if(!user)return res.status(404).json({success:false,message:"User not found"});res.set("Cache-Control","no-store");res.json({success:true,freeTickets:Number(user.spinTickets||0)})}catch(e){res.status(500).json({success:false,message:"Unable to load spin tickets"})}});

app.post("/api/me/lucky-spin/spin",auth,async(req,res)=>{try{
 const user=await User.findOneAndUpdate({_id:req.auth.id,role:"user",spinTickets:{$gt:0}},{$inc:{spinTickets:-1}},{new:true});
 if(!user)return res.status(400).json({success:false,message:"You do not have any free spin tickets"});
 const prizes=[
  {id:"no_reward",label:"No Rewards",amount:0,weight:79},
  {id:"usd10",label:"$10",amount:10,weight:12},
  {id:"usd50",label:"$50",amount:50,weight:6},
  {id:"usd1000",label:"$1,000",amount:1000,weight:1},
  {id:"iphone18promax",label:"iPhone 18 Pro Max",amount:0,weight:1},
  {id:"five_tickets",label:"5 Tickets",amount:0,weight:1}
 ];
 const mode=["random","no_reward","usd10","usd50","usd1000","iphone18promax","five_tickets"].includes(user.luckySpinMode)?user.luckySpinMode:"random";
 let prize;
 if(mode==="random"){const total=prizes.reduce((n,p)=>n+p.weight,0);let pick=Math.random()*total;prize=prizes.find(p=>(pick-=p.weight)<=0)||prizes[0];}
 else prize=prizes.find(p=>p.id===mode)||prizes[0];
 let creditedUSDT=0;
 if(prize.amount>0){const balances=walletMap(user),before=Number(balances.USDT||0);creditedUSDT=Number(prize.amount.toFixed(2));setWalletBalance(user,"USDT",Number((before+creditedUSDT).toFixed(2)));}
 if(prize.id==="five_tickets")user.spinTickets=Number(user.spinTickets||0)+5;
 const spinId=new mongoose.Types.ObjectId().toString();
 user.spinHistory=user.spinHistory||[];
 user.spinHistory.unshift({spinId,prizeId:prize.id,label:prize.label,amount:Number(prize.amount||0),creditedUSDT,claimStatus:"unclaimed",createdAt:new Date()});
 await Notification.create({userId:user._id,type:"lucky_spin",title:"Lucky Spin result",text:"You received: "+prize.label+(creditedUSDT>0?" ("+creditedUSDT.toFixed(2)+" USDT credited)":"."),metadata:{spinId,prizeId:prize.id,label:prize.label,creditedUSDT}});
 if(user.spinHistory.length>200)user.spinHistory=user.spinHistory.slice(0,200);
 syncLegacyBalance(user);await user.save();
 try{await Notification.create({userId:user._id,type:"lucky_spin",title:"Lucky Spin result",text:"You received: "+prize.label+(creditedUSDT>0?" ("+creditedUSDT.toFixed(2)+" USDT credited)":""),metadata:{spinId,prizeId:prize.id,label:prize.label,creditedUSDT}});}catch(notificationError){console.error("Lucky Spin notification failed",notificationError.message);}
 res.set("Cache-Control","no-store");
 return res.json({success:true,spinId,prize:{id:prize.id,label:prize.label,amount:prize.amount},creditedUSDT,freeTickets:Number(user.spinTickets||0),claimStatus:"unclaimed",user:publicUser(user)});
 }catch(e){console.error("Lucky Spin draw failed",e);res.status(500).json({success:false,message:"Unable to complete spin"})}});

app.get("/api/me/lucky-spin/history",auth,async(req,res)=>{try{const user=await User.findById(req.auth.id).select("spinHistory");if(!user)return res.status(404).json({success:false,message:"User not found"});res.set("Cache-Control","no-store");res.json({success:true,history:(user.spinHistory||[]).slice().sort((a,b)=>new Date(b.createdAt)-new Date(a.createdAt)).map(x=>({spinId:x.spinId,prizeId:x.prizeId,label:x.label,amount:Number(x.amount||0),creditedUSDT:Number(x.creditedUSDT||0),claimStatus:x.claimStatus||"unclaimed",createdAt:x.createdAt,claimedAt:x.claimedAt||null}))})}catch(e){console.error("Lucky Spin history",e);res.status(500).json({success:false,message:"Unable to load spin history"})}});
app.post("/api/me/lucky-spin/:spinId/claim",auth,async(req,res)=>{try{const user=await User.findById(req.auth.id);if(!user)return res.status(404).json({success:false,message:"User not found"});const item=(user.spinHistory||[]).find(x=>x.spinId===req.params.spinId);if(!item)return res.status(404).json({success:false,message:"Spin result not found"});if(item.claimStatus!=="claimed"){item.claimStatus="claimed";item.claimedAt=new Date();await user.save();}res.json({success:true,spinId:item.spinId,prizeId:item.prizeId,claimStatus:item.claimStatus,claimedAt:item.claimedAt})}catch(e){console.error("Lucky Spin claim",e);res.status(500).json({success:false,message:"Unable to claim spin result"})}});

app.post("/api/admin/users/:id/lucky-spin/setting",auth,admin,async(req,res)=>{try{
 if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid user id"});
 const mode=String(req.body?.mode||"");
 const allowed=["random","no_reward","usd10","usd50","usd1000","iphone18promax","five_tickets"];
 if(!allowed.includes(mode))return res.status(400).json({success:false,message:"Invalid wheel setting"});
 const user=await User.findOneAndUpdate({_id:req.params.id,role:"user"},{$set:{luckySpinMode:mode}},{new:true});
 if(!user)return res.status(404).json({success:false,message:"User not found"});
 res.json({success:true,userId:String(user._id),username:user.username,mode:user.luckySpinMode});
 }catch(e){console.error("Admin Lucky Spin setting",e);res.status(500).json({success:false,message:"Unable to save wheel setting"})}});
app.post("/api/admin/users/:id/lucky-spin/tickets",auth,admin,async(req,res)=>{try{if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid user id"});const delta=Number(req.body?.delta);if(!Number.isInteger(delta)||delta===0||Math.abs(delta)>10000)return res.status(400).json({success:false,message:"Ticket adjustment must be a non-zero whole number between -10000 and 10000"});const user=await User.findOneAndUpdate({_id:req.params.id,role:"user",$expr:{$gte:[{$ifNull:["$spinTickets",0]},Math.max(0,-delta)]}},{$inc:{spinTickets:delta}},{new:true});if(!user){const exists=await User.exists({_id:req.params.id,role:"user"});if(!exists)return res.status(404).json({success:false,message:"User not found"});return res.status(400).json({success:false,message:"Ticket balance would become negative"});}res.json({success:true,userId:String(user._id),username:user.username,freeTickets:Number(user.spinTickets||0),message:"Lucky Spin tickets updated"})}catch(e){console.error("Admin ticket adjustment",e);res.status(500).json({success:false,message:"Unable to update spin tickets"})}});

app.get("/api/admin/users/:id/insufficient-balance",auth,admin,async(req,res)=>{
  const user=await User.findById(req.params.id);
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  res.json({success:true,rule:{enabled:Boolean(user.insufficientBalanceEnabled),taskNumber:Number(user.insufficientBalanceTaskNumber||0),requiredAmount:Number(user.insufficientBalanceRequiredAmount||0),remainingAmount:Number(user.insufficientBalanceRemainingAmount ?? user.insufficientBalanceRequiredAmount ?? 0),commissionMultiplier:Number(user.insufficientBalanceCommissionMultiplier||1)}});
});
app.post("/api/admin/users/:id/insufficient-balance",auth,admin,async(req,res)=>{
  const enabled=req.body?.enabled===true || String(req.body?.enabled).toLowerCase()==="true";
  const taskNumber=Number(req.body?.taskNumber||0),requiredAmount=Number(req.body?.requiredAmount||0),commissionMultiplier=Number(req.body?.commissionMultiplier||1);
  if(enabled&&(!Number.isInteger(taskNumber)||taskNumber<1||taskNumber>5))return res.status(400).json({success:false,message:"Task number must be between 1 and 5"});
  if(enabled&&(!Number.isFinite(requiredAmount)||requiredAmount<=0))return res.status(400).json({success:false,message:"Required amount must be greater than 0"});
  if(enabled&&(!Number.isFinite(commissionMultiplier)||commissionMultiplier<1||commissionMultiplier>20))return res.status(400).json({success:false,message:"Commission multiplier must be between 1 and 20x"});
  const user=await User.findByIdAndUpdate(req.params.id,{$set:{insufficientBalanceEnabled:enabled,insufficientBalanceTaskNumber:enabled?taskNumber:0,insufficientBalanceRequiredAmount:enabled?Number(requiredAmount.toFixed(2)):0,insufficientBalanceRemainingAmount:enabled?Number(requiredAmount.toFixed(2)):0,insufficientBalanceCommissionMultiplier:enabled?commissionMultiplier:1}},{new:true,runValidators:true});
  if(!user)return res.status(404).json({success:false,message:"User not found"});
  res.json({success:true,rule:{enabled:Boolean(user.insufficientBalanceEnabled),taskNumber:Number(user.insufficientBalanceTaskNumber||0),requiredAmount:Number(user.insufficientBalanceRequiredAmount||0),remainingAmount:Number(user.insufficientBalanceRemainingAmount||0),commissionMultiplier:Number(user.insufficientBalanceCommissionMultiplier||1)},user:publicUser(user)});
});

app.post("/api/admin/users/:id/reset-withdrawal-password",auth,admin,async(req,res)=>{
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid user id"});
    const newPassword=String(req.body?.newPassword||"");
    if(newPassword.length<6||newPassword.length>128)return res.status(400).json({success:false,message:"Withdrawal password must be 6 to 128 characters"});
    const user=await User.findById(req.params.id).select("+withdrawalPasswordHash");
    if(!user||user.role!=="user")return res.status(404).json({success:false,message:"Platform user not found"});
    user.withdrawalPasswordHash=hashPassword(newPassword);
    await user.save();
    const saved=await User.findById(user._id).select("+withdrawalPasswordHash role");
    if(!saved||saved.role!=="user"||!verifyPassword(newPassword,saved.withdrawalPasswordHash))return res.status(500).json({success:false,message:"Withdrawal password reset could not be verified"});
    console.log("Admin reset withdrawal password for user",String(user._id));
    res.json({success:true,passwordChanged:true,message:"User withdrawal password reset successfully"});
  }catch(e){console.error("Admin reset user withdrawal password",e);res.status(500).json({success:false,message:"Unable to reset withdrawal password"});}
});
app.put("/api/admin/users/:id/bank-accounts",auth,admin,async(req,res)=>{
  try{
    if(!mongoose.isValidObjectId(req.params.id))return res.status(400).json({success:false,message:"Invalid user id"});
    if(!Array.isArray(req.body?.bankAccounts)||req.body.bankAccounts.length>20)return res.status(400).json({success:false,message:"Bank accounts must be a list of up to 20 accounts"});
    const bankAccounts=[];
    for(const item of req.body.bankAccounts){
      const bankName=String(item?.bankName||"").trim(),accountName=String(item?.accountName||"").trim(),accountNumber=String(item?.accountNumber||"").trim(),additionalDetails=String(item?.additionalDetails||"").trim();
      if(!bankName||!accountName||!accountNumber)return res.status(400).json({success:false,message:"Bank name, account name and account number are required"});
      if(bankName.length>120||accountName.length>120||accountNumber.length>160||additionalDetails.length>1000)return res.status(400).json({success:false,message:"Bank account information is too long"});
      const entry={bankName,accountName,accountNumber,additionalDetails};
      if(item._id&&mongoose.isValidObjectId(item._id))entry._id=item._id;
      if(item.createdAt&&Number.isFinite(new Date(item.createdAt).getTime()))entry.createdAt=new Date(item.createdAt);
      bankAccounts.push(entry);
    }
    const user=await User.findById(req.params.id);
    if(!user||user.role!=="user")return res.status(404).json({success:false,message:"Platform user not found"});
    user.bankAccounts=bankAccounts;await user.save();
    const saved=await User.findById(user._id).select("bankAccounts");
    res.json({success:true,message:"User bank information updated",bankAccounts:(saved.bankAccounts||[]).map(a=>({id:a._id,bankName:a.bankName,accountName:a.accountName,accountNumber:a.accountNumber,additionalDetails:a.additionalDetails||"",createdAt:a.createdAt}))});
  }catch(e){console.error("Admin update user bank accounts",e);res.status(500).json({success:false,message:"Unable to update bank information"});}
});

app.post("/api/admin/users/:id/reset-password",auth,admin,async(req,res)=>{
  try{
    if(!mongoose.isValidObjectId(req.params.id))
      return res.status(400).json({success:false,message:"Invalid user id"});
    const newPassword=String(req.body?.newPassword||"");
    if(newPassword.length<8)
      return res.status(400).json({success:false,message:"New password must be at least 8 characters"});
    if(newPassword.length>128)
      return res.status(400).json({success:false,message:"New password is too long"});
    const user=await User.findById(req.params.id);
    if(!user || user.role!=="user")
      return res.status(404).json({success:false,message:"Platform user not found"});
    user.passwordHash=hashPassword(newPassword);
    await user.save();
    const saved=await User.findById(user._id).select("passwordHash role");
    if(!saved || saved.role!=="user" || !verifyPassword(newPassword,saved.passwordHash))
      return res.status(500).json({success:false,message:"Password reset could not be verified"});
    console.log("Admin reset login password for user",String(user._id));
    res.json({success:true,passwordChanged:true,message:"User login password reset successfully"});
  }catch(e){
    console.error("Admin reset user password",e);
    res.status(500).json({success:false,message:"Unable to reset user password"});
  }
});
app.get("/api/admin/users/:id/balances",auth,admin,async(req,res)=>{
  const user=await User.findById(req.params.id);if(!user)return res.status(404).json({success:false,message:"User not found"});
  res.json({success:true,balances:walletMap(user)}); 
});
app.post("/api/admin/users/:id/balance",auth,admin,async(req,res)=>{
  let session;
  try{
    // Accept both "amount" and the admin UI's legacy "delta" field.
    const rawAmount=req.body?.amount ?? req.body?.delta;
    const amount=Number(rawAmount);
    const currency=normCurrency(req.body?.currency);
    if(!Number.isFinite(amount)||amount===0)return res.status(400).json({success:false,message:"Enter a non-zero balance change"});
    const deltaUSDT=Number(convertCurrencyAmount(amount,currency,"USDT").toFixed(2));
    if(!Number.isFinite(deltaUSDT)||deltaUSDT===0)return res.status(400).json({success:false,message:"Balance change is too small after currency conversion"});
    let result;
    session=await mongoose.startSession();
    await session.withTransaction(async()=>{
      const user=await User.findById(req.params.id).session(session);
      if(!user)throw Object.assign(new Error("User not found"),{status:404});
      // Requests routed from the separate VIP Channel Admin service are restricted
      // to VIP Channel member accounts only; VIP admins can touch only their own users.
      if(req.auth?.platformScope==="vip-channel"){
        if(user.role!=="user"||!user.vipChannelOwnerAdminId)
          throw Object.assign(new Error("User is not part of the VIP Channel platform"),{status:404});
        if(req.auth?.adminType==="vip_channel_admin"&&String(user.vipChannelOwnerAdminId)!==String(req.auth.id))
          throw Object.assign(new Error("User is not assigned to this VIP Channel Admin"),{status:404});
      }
      const current=Number(walletMap(user).USDT||0);
      const next=Number((current+deltaUSDT).toFixed(2));
      if(next<0)throw Object.assign(new Error("Balance cannot be negative"),{status:400,currentBalance:current});
      setWalletBalance(user,"USDT",next);
      if(deltaUSDT>0)applyInsufficientBalanceCredit(user,deltaUSDT);
      syncLegacyBalance(user);
      await user.save({session});
      const actorName=String(req.auth?.username||"Admin").slice(0,80);
      const direction=deltaUSDT>0?"add":"subtract";
      const ledgerDocs=await Transaction.create([{
        userId:user._id,
        type:deltaUSDT>0?"admin_balance_add":"admin_balance_subtract",
        amount:Number(Math.abs(deltaUSDT).toFixed(2)),
        currency:"USDT",
        convertedAmountUSDT:Number(Math.abs(deltaUSDT).toFixed(2)),
        status:"approved",
        note:"Admin balance "+direction+" by "+actorName,
        details:{
          adminId:String(req.auth?.id||""),
          adminUsername:actorName,
          adjustmentId:String(req.body?.adjustmentId||""),
          adjustmentDirection:direction,
          signedAmountUSDT:deltaUSDT,
          inputAmount:amount,
          inputCurrency:currency,
          previousBalanceUSDT:current,
          newBalanceUSDT:next
        },
        reviewedAt:new Date(),
        createdAt:new Date()
      }],{session});
      result={userId:user._id,previousBalance:current,newBalance:next,amount:deltaUSDT,transactionId:String(ledgerDocs[0]._id)};
    });
    const fresh=await User.findById(result.userId);
    res.json({
      success:true,
      user:publicUser(fresh),
      currency:"USDT",
      amount:result.amount,
      transactionId:result.transactionId,
      previousBalance:result.previousBalance,
      newBalance:result.newBalance,
      balances:{USDT:result.newBalance}
    });
  }catch(error){
    console.error("Admin balance adjustment:",error);
    res.status(error.status||500).json({success:false,message:error.message||"Unable to update balance",currentBalance:error.currentBalance});
  }finally{
    if(session)await session.endSession();
  }
});
app.get("/api/admin/products",auth,admin,async(req,res)=>{
  res.json({success:true,products:await Product.find().sort({createdAt:1})});
});
app.post("/api/admin/products",auth,admin,async(req,res)=>{
  res.json({success:true,product:await Product.create(req.body)});
});
app.put("/api/admin/products/:id",auth,admin,async(req,res)=>{
  res.json({success:true,product:await Product.findByIdAndUpdate(req.params.id,req.body,{new:true})});
});
app.patch("/api/admin/products/:id",auth,admin,async(req,res)=>{
  res.json({success:true,product:await Product.findByIdAndUpdate(req.params.id,req.body,{new:true})});
});
app.delete("/api/admin/products/:id",auth,admin,async(req,res)=>{
  await Product.findByIdAndDelete(req.params.id);
  res.json({success:true});
});
app.get("/api/admin/messages",auth,admin,async(req,res)=>{
  res.json({success:true,messages:await Message.find().sort({createdAt:-1})});
});
app.post("/api/admin/messages",auth,admin,async(req,res)=>{
  const userId=req.body?.userId;
  const text=String(req.body?.text||"").trim();
  if(!userId||!text)return res.status(400).json({success:false,message:"userId and text are required"});
  const m=await Message.create({
    userId,subject:String(req.body?.subject||"Customer Service"),
    text,sender:"admin",read:false
  });
  res.json({success:true,message:m});
});

app.get("/api/admin/chat/:userId",auth,admin,async(req,res)=>{
  try{
    const messages=await Message.find({userId:req.params.userId}).sort({createdAt:1});
    res.json({success:true,messages});
  }catch(e){
    res.status(500).json({success:false,message:"Unable to load chat"});
  }
});

app.post("/api/admin/chat/:userId/reply",auth,admin,async(req,res)=>{
  try{
    const text=String(req.body?.text||"").trim();
    if(!text)return res.status(400).json({success:false,message:"Reply is required"});
    const message=await Message.create({
      userId:req.params.userId,
      sender:"admin",
      text,
      read:false,
      createdAt:new Date()
    });
    res.json({success:true,message});
  }catch(e){
    res.status(500).json({success:false,message:"Unable to send reply"});
  }
});

async function ensureProductCatalog(){
  const catalogNames=["Premium Stainless Steel Screw Set","CAT6 Flat Patch Cord","Aluminum Fountain Pen","Waterproof Self Adhesive Wallpaper","Smart Home Accessory","Cordless Power Drill","Rechargeable LED Work Light","USB-C Fast Charging Cable","Wireless Mouse","Mechanical Keyboard","Laptop Stand","Phone Holder","Bluetooth Speaker","Smart LED Bulb","Portable Power Bank","Digital Kitchen Scale","Stainless Steel Water Bottle","Non Slip Floor Mat","Microfiber Cleaning Cloth","Storage Organizer Box","Desk Lamp","Notebook Set","Ballpoint Pen Set","A4 Document Folder","Adhesive Tape Set","Precision Screwdriver Kit","Measuring Tape","Mini Hand Tool Set","Safety Work Gloves","Protective Face Shield","Cable Management Clips","HDMI Cable","USB Hub","Ethernet Network Adapter","Wireless Door Sensor","Smart Plug","Motion Sensor Light","Desk Organizer","Travel Adapter","Phone Charging Stand","Tablet Stand","Computer Webcam","Mini Tripod","Reusable Shopping Bag","Kitchen Storage Container","Silicone Spatula Set","Non Stick Pan","Coffee Mug Set","Kitchen Knife Organizer","Bathroom Storage Rack","Laundry Storage Bag","Foldable Storage Basket","Home Decoration Frame","Curtain Tieback Set","Wall Hook Set","Furniture Handle Set","Door Stopper Set","Garden Hand Tool Set","Plant Watering Bottle","LED String Light","Outdoor Utility Rope","Compact Tool Box","Multi Purpose Cleaning Brush","Reusable Food Cover Set","Portable Sewing Kit","Travel Toiletry Organizer","Document Storage Case","Cable Tester","Mini Digital Thermometer","Rechargeable Flashlight","Magnetic Tool Holder"];
  const existing=await Product.find({name:{$in:catalogNames}}).select("name"),have=new Set(existing.map(p=>p.name));
  const images=catalogNames.map(name=>"https://picsum.photos/seed/"+encodeURIComponent(name)+"/900/600");
  const add=catalogNames.filter(n=>!have.has(n)).map((name,i)=>({
    name,description:"Marketplace product review task item.",category:"General",price:0,
    profitRate:8+(i%6),image:images[i%images.length],requiredVip:1,active:true,
    valueTier:1+(i%5)
  }));
  if(add.length)await Product.insertMany(add);
  // Give every seeded catalog product its own stable image so the full catalog
  // does not reuse the same five pictures.
  const catalogProducts=await Product.find({name:{$in:catalogNames}});
  for(const p of catalogProducts){
    const expected="https://picsum.photos/seed/"+encodeURIComponent(p.name)+"/900/600";
    if(!p.image || !String(p.image).includes("picsum.photos")){
      p.image=expected;
      await p.save();
    }
  }
  const missingTier=await Product.find({name:{$in:catalogNames},$or:[{valueTier:{$exists:false}},{valueTier:{$lt:1}},{valueTier:{$gt:5}}]});
  for(const p of missingTier){
    const idx=catalogNames.indexOf(p.name);
    p.valueTier=idx>=0?1+(idx%5):3;
    await p.save();
  }
}


// Staging Gallery Feed storage (single editable feed document)
const GalleryFeedSchema=new mongoose.Schema({key:{type:String,unique:true,default:"gallery"},updatedAt:{type:Date,default:Date.now},videos:{type:Array,default:[]},photos:{type:Array,default:[]},sourcePolicy:{type:String,default:"Use only content you own, license, or have permission to display."}},{collection:"staging_gallery_feed"});
const GalleryFeed=mongoose.model("GalleryFeed",GalleryFeedSchema);
function galleryEntryList(items){if(!Array.isArray(items)||items.length>500)throw new Error("Each gallery list must contain up to 500 entries");return items.map(x=>{const title=String(x?.title||"").trim(),url=String(x?.url||"").trim(),thumbnail=String(x?.thumbnail||"").trim();if(!title||title.length>200)throw new Error("Entry title is required (max 200 characters)");for(const v of [url,...(thumbnail?[thumbnail]:[])]){const u=new URL(v);if(!["http:","https:"].includes(u.protocol))throw new Error("Only HTTP/HTTPS URLs are allowed");}const item={title,url};if(thumbnail)item.thumbnail=thumbnail;return item;});}
app.get("/api/gallery/feed",async(req,res)=>{try{const f=await GalleryFeed.findOne({key:"gallery"}).lean();res.set("Cache-Control","no-store");res.json({updatedAt:f?.updatedAt||null,videos:f?.videos||[],photos:f?.photos||[],sourcePolicy:f?.sourcePolicy||"Use only authorized content."});}catch(e){res.status(500).json({success:false,message:"Feed load failed"});}});
app.put("/api/admin/gallery/feed",auth,admin,async(req,res)=>{try{if(req.auth?.adminType!=="superadmin")return res.status(403).json({success:false,message:"Main admin only"});const videos=galleryEntryList(req.body?.videos||[]),photos=galleryEntryList(req.body?.photos||[]);const updatedAt=new Date();const feed=await GalleryFeed.findOneAndUpdate({key:"gallery"},{$set:{videos,photos,updatedAt,sourcePolicy:"Use only content you own, license, or have permission to display."}},{upsert:true,new:true});res.set("Cache-Control","no-store");res.json({success:true,updatedAt:feed.updatedAt,videos:feed.videos,photos:feed.photos});}catch(e){res.status(400).json({success:false,message:e.message||"Unable to save feed"});}});

async function start(){
  if(!MONGO_URL)throw new Error("MONGO_URL is not configured");
  await mongoose.connect(MONGO_URL);
  // Sweet now supports admin-reviewed repeat-device registrations. Remove the
  // former unique device index without touching user records; keep a lookup index.
  try{await User.collection.dropIndex("sweet_registration_device_unique");}
  catch(indexError){if(indexError?.codeName!=="IndexNotFound"&&indexError?.code!==27)console.warn("Sweet device index migration:",indexError.message);}
  await User.collection.createIndex({registrationDeviceHash:1},{partialFilterExpression:{registrationDeviceHash:{$type:"string"}},name:"sweet_registration_device_lookup"});
   // Global order IDs are shared by many activation documents; replace the old unique index.
   try{await Activation.collection.dropIndex("orderNumber_1");}
   catch(indexError){if(indexError?.codeName!=="IndexNotFound"&&indexError?.code!==27)throw indexError;}
   await Activation.collection.createIndex({orderNumber:1},{name:"orderNumber_1"});
  // Do not rewrite existing user balances during server startup. User balances
  // must remain unchanged; wallet normalization requires an explicit, audited recovery.
  await ensureProductCatalog();
  console.log("MongoDB connected successfully");
  app.listen(PORT,()=>console.log(`Zonguru backend running on port ${PORT}`));
}
start().catch(e=>{
  console.error("Startup error:",e);
  process.exit(1);
});
